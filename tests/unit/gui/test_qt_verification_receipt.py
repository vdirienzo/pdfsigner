"""GUI tests for accessible verification receipt saving from signing and validation."""

from __future__ import annotations

import hashlib
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from PySide6.QtWidgets import QMessageBox

from pdfsigner.config.settings import Settings
from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.reports.verification_receipt import (
    VerificationReceiptError,
    extract_receipt_qr_payload,
)
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance
from pdfsigner.core.signer.qr_verify import verify_qr_payload
from pdfsigner.core.stamp.qr_payload import QRPayload, parse_qr_payload
from pdfsigner.core.validator.pdf_validator import PDFValidator
from pdfsigner.core.validator.post_sign import verify_signed_output
from pdfsigner.core.validator.validation_context import ValidationPolicy
from pdfsigner.core.validator.validator_types import (
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.gui import main_window as main_window_module
from pdfsigner.gui import services as gui_services
from pdfsigner.gui.dialogs import validation_dialog as validation_module
from pdfsigner.gui.dialogs.validation_dialog import ValidationDialog
from pdfsigner.gui.main_window import MainWindow
from pdfsigner.gui.models import (
    SignFileResult,
    SignOutcome,
    normalize_pdf_path,
)
from pdfsigner.gui.recent_files import RecentFilesStore
from tests.fixtures.test_certificates import create_basic_pkcs12

pytestmark = pytest.mark.gui

OFFLINE_POLICY = ValidationPolicy(use_system_roots=False, allow_network=False)
P12_PASSWORD = "gui-receipt-p12-secret"  # noqa: S105
PDF_USER_PASSWORD = "gui-receipt-pdf-user"  # noqa: S105
PDF_OWNER_PASSWORD = "gui-receipt-pdf-owner"  # noqa: S105


def _make_pdf(path: Path) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=600)
        page.insert_text((72, 72), "GUI receipt test document")
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _make_encrypted_pdf(path: Path) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=600)
        page.insert_text((72, 72), "Encrypted GUI receipt test document")
        doc.save(
            str(path),
            encryption=fitz.PDF_ENCRYPT_AES_256,
            owner_pw=PDF_OWNER_PASSWORD,
            user_pw=PDF_USER_PASSWORD,
        )
    finally:
        doc.close()
    return path


def _signer_settings(tmp_path: Path) -> SimpleNamespace:
    return SimpleNamespace(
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
        tsa_username=None,
        tsa_password=None,
        archive_ts_tsa_urls=[],
        signature_template="",
        signature_position="auto",
        auto_verify_after_signing=False,
        validation_custom_ca_dir="",
        validation_use_system_trust_store=False,
        validation_allow_network=False,
        validation_revocation_mode="soft-fail",
        validation_network_timeout=10,
        eidas_enabled=False,
        argentine_compliance_enabled=False,
    )


def _patch_signer(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    settings = _signer_settings(tmp_path)
    monkeypatch.setattr("pdfsigner.core.signer.pdf_signer.get_settings", lambda: settings)
    monkeypatch.setattr(gui_services, "get_settings", lambda: settings)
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


def _write_trust_ca(directory: Path, signer) -> Path:
    cert = x509.load_der_x509_certificate(signer.signing_cert.dump())
    ca_dir = directory / "trusted_ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    (ca_dir / "signer.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return ca_dir


def _receipt_text(path: Path) -> str:
    with fitz.open(path) as document:
        assert document.page_count == 1
        return " ".join(" ".join(page.get_text() for page in document).split())


def _sign_plain_pdf(source: Path, output: Path, signer, *, field_name: str) -> Path:
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import signers
    from pyhanko.sign.fields import SigFieldSpec, SigSeedSubFilter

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


@pytest.fixture(scope="module")
def p12_signer(tmp_path_factory: pytest.TempPathFactory):
    directory = tmp_path_factory.mktemp("gui_receipt_signer")
    path, password = create_basic_pkcs12(
        directory / "signer.p12",
        password=P12_PASSWORD,
        common_name="GUI Receipt Signer",
    )
    return create_pkcs12_signer(path, password)


@pytest.fixture
def trusted_ca(tmp_path: Path, p12_signer) -> Path:
    return _write_trust_ca(tmp_path, p12_signer)


@pytest.fixture
def signed_document(
    tmp_path: Path,
    p12_signer,
    trusted_ca: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    _patch_signer(monkeypatch, tmp_path)
    _patch_validator_trust(monkeypatch, trusted_ca)
    source = _make_pdf(tmp_path / "source.pdf")
    output = tmp_path / "source_signed.pdf"
    result = PDFSigner(signer=p12_signer).sign_pdf(
        source,
        output_path=output,
        appearance=SignatureAppearance(visible=False),
        template_override="",
        embed_ltv=False,
    )
    assert result.success is True, result.error
    verification = verify_signed_output(output)
    assert verification.checked is True
    assert verification.valid is True
    assert verification.trusted is True
    validation_result = PDFValidator(policy=OFFLINE_POLICY).validate(output)
    return SimpleNamespace(
        source=source,
        output=output,
        verification=verification,
        validation_result=validation_result,
    )


@pytest.fixture
def encrypted_signed_document(
    tmp_path: Path,
    p12_signer,
    trusted_ca: Path,
    monkeypatch: pytest.MonkeyPatch,
):
    _patch_signer(monkeypatch, tmp_path)
    _patch_validator_trust(monkeypatch, trusted_ca)
    source = _make_encrypted_pdf(tmp_path / "locked.pdf")
    output = tmp_path / "locked_signed.pdf"
    result = PDFSigner(signer=p12_signer).sign_pdf(
        source,
        output_path=output,
        appearance=SignatureAppearance(visible=False),
        template_override="",
        embed_ltv=False,
        password=PDF_USER_PASSWORD,
    )
    assert result.success is True, result.error
    verification = verify_signed_output(output, password=PDF_USER_PASSWORD)
    assert verification.checked is True
    assert verification.valid is True
    validation_result = PDFValidator(policy=OFFLINE_POLICY).validate(
        output,
        password=PDF_USER_PASSWORD,
    )
    return SimpleNamespace(
        source=source,
        output=output,
        verification=verification,
        validation_result=validation_result,
    )


@pytest.fixture
def window(qapp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    nss_dir = tmp_path / ".nss"
    nss_dir.mkdir()
    settings = Settings(
        nss_db_path=nss_dir,
        dry_run=True,
        recent_files_enabled=False,
        pin_cache_enabled=False,
        system_notifications_enabled=False,
        log_level="WARNING",
        theme="light",
    )
    monkeypatch.setattr("pdfsigner.config.settings._settings", settings)
    monkeypatch.setattr("pdfsigner.gui.main_window.get_settings", lambda: settings)
    store = RecentFilesStore(path=tmp_path / "recent.json")
    monkeypatch.setattr("pdfsigner.gui.main_window.get_recent_files_store", lambda: store)
    monkeypatch.setattr(MainWindow, "_load_dry_run_certificates", lambda self: None)
    monkeypatch.setattr(
        main_window_module.QMessageBox,
        "warning",
        lambda *args, **kwargs: QMessageBox.StandardButton.Ok,
    )
    main_window = MainWindow()
    yield main_window
    main_window.close()
    main_window.deleteLater()
    qapp.processEvents()


def _finish_signing(
    window: MainWindow,
    document: SimpleNamespace,
    *,
    warnings: list[str] | None = None,
    password: str | None = None,
) -> None:
    verification = document.verification
    if password is not None:
        window._pdf_passwords[normalize_pdf_path(document.source)] = password
    result = SignFileResult(
        success=True,
        input_path=document.source,
        output_path=document.output,
        verified=True,
        trusted=verification.trusted,
        pades_level=verification.pades_level.value,
        verification=verification,
        warnings=list(warnings or []),
        field_name=verification.signature_field,
    )
    window.file_list.add_file(document.source)
    window._active_sign_files = [document.source]
    window._active_preflight_failed = {}
    window._on_sign_finished(
        SignOutcome(
            total=1,
            successful=1,
            failed=0,
            results=[result],
            dry_run=False,
        )
    )


class TestMainWindowReceipt:
    def test_verified_signing_exposes_accessible_receipt_and_saves_scope_file(
        self,
        window: MainWindow,
        signed_document: SimpleNamespace,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        _finish_signing(
            window,
            signed_document,
            warnings=["Signature intact, certificate untrusted"],
        )
        assert window.job_panel.receipt_available is True
        assert not window.job_panel.save_receipt_button.isHidden()
        assert window.job_panel.save_receipt_button.isEnabled()
        button = window.job_panel.save_receipt_button
        assert button.text() == "Save verification receipt…"
        assert button.accessibleName() == "Save verification receipt…"
        assert button.accessibleDescription()
        assert window.save_receipt_action.isEnabled()
        assert window.save_receipt_action.text() == "Save verification receipt…"

        chosen = tmp_path / "custom_receipt.pdf"
        calls: list[tuple[str, str, str]] = []

        def fake_save(parent, caption, directory, file_filter):
            calls.append((caption, directory, file_filter))
            return (str(chosen), file_filter)

        monkeypatch.setattr(
            main_window_module.QFileDialog,
            "getSaveFileName",
            fake_save,
        )
        signed_bytes = signed_document.output.read_bytes()
        button.click()

        assert len(calls) == 1
        assert calls[0][0] == "Save verification receipt"
        assert calls[0][1] == str(signed_document.output.with_name("source_signed_receipt.pdf"))
        assert "*.pdf" in calls[0][2]
        assert chosen.is_file()
        assert window.toast.property("tone") == "success"
        assert "Verification receipt saved" in window.statusBar().currentMessage()

        assert signed_document.output.read_bytes() == signed_bytes
        text = _receipt_text(chosen)
        assert "GUI Receipt Signer" in text
        assert "TRUSTED" in text
        assert "NOT TRUSTED" not in text
        assert "VERIFIED" in text
        assert hashlib.sha256(signed_bytes).hexdigest() in "".join(text.split()).lower()
        assert "Signature intact, certificate untrusted" in text

        payload_uri = extract_receipt_qr_payload(chosen)
        assert payload_uri is not None
        payload = parse_qr_payload(payload_uri)
        assert isinstance(payload, QRPayload)
        assert payload.scope == "file"
        report = verify_qr_payload(
            signed_document.output,
            payload,
            policy=OFFLINE_POLICY,
        )
        assert report.scope == "file"
        assert report.file_hash_matches is True
        assert report.qr_matches_signature is True
        assert report.verified is True

    def test_receipt_dialog_cancel_is_safe(
        self,
        window: MainWindow,
        signed_document: SimpleNamespace,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _finish_signing(window, signed_document)
        warnings: list[tuple] = []
        monkeypatch.setattr(
            main_window_module.QMessageBox,
            "warning",
            lambda *args, **kwargs: warnings.append(args) or QMessageBox.StandardButton.Ok,
        )
        monkeypatch.setattr(
            main_window_module.QFileDialog,
            "getSaveFileName",
            lambda *args, **kwargs: ("", ""),
        )
        window.job_panel.save_receipt_button.click()
        assert warnings == []
        assert window.statusBar().currentMessage() == "Verification receipt not saved"
        assert not signed_document.output.with_name("source_signed_receipt.pdf").exists()

    def test_receipt_error_shows_clear_warning_and_keeps_signed_output(
        self,
        window: MainWindow,
        signed_document: SimpleNamespace,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        _finish_signing(window, signed_document)
        chosen = tmp_path / "failed_receipt.pdf"
        warnings: list[tuple] = []
        monkeypatch.setattr(
            main_window_module.QMessageBox,
            "warning",
            lambda *args, **kwargs: warnings.append(args) or QMessageBox.StandardButton.Ok,
        )
        monkeypatch.setattr(
            main_window_module.QFileDialog,
            "getSaveFileName",
            lambda *args, **kwargs: (str(chosen), "PDF files (*.pdf)"),
        )

        def failing_receipt(*args, **kwargs):
            raise VerificationReceiptError("receipt write boom")

        monkeypatch.setattr(main_window_module, "build_verification_receipt", failing_receipt)
        signed_bytes = signed_document.output.read_bytes()
        window.job_panel.save_receipt_button.click()

        assert len(warnings) == 1
        _parent, title, message = warnings[0]
        assert title == "Verification receipt"
        assert "Could not save verification receipt: receipt write boom" in message
        assert window.toast.property("tone") == "warning"
        assert not chosen.exists()
        assert signed_document.output.read_bytes() == signed_bytes

    def test_encrypted_signing_receipt_uses_in_memory_password_and_clears_on_close(
        self,
        window: MainWindow,
        encrypted_signed_document: SimpleNamespace,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        _finish_signing(
            window,
            encrypted_signed_document,
            password=PDF_USER_PASSWORD,
        )
        assert normalize_pdf_path(encrypted_signed_document.source) not in window._pdf_passwords
        assert window.job_panel.receipt_available is True
        chosen = tmp_path / "locked_receipt.pdf"
        monkeypatch.setattr(
            main_window_module.QFileDialog,
            "getSaveFileName",
            lambda *args, **kwargs: (str(chosen), "PDF files (*.pdf)"),
        )
        window.job_panel.save_receipt_button.click()
        assert chosen.is_file()
        receipt_bytes = chosen.read_bytes()
        assert PDF_USER_PASSWORD.encode() not in receipt_bytes
        text = _receipt_text(chosen)
        assert "Encrypted PDF" in text
        assert PDF_USER_PASSWORD not in text
        payload_uri = extract_receipt_qr_payload(chosen)
        assert payload_uri is not None
        report = verify_qr_payload(
            encrypted_signed_document.output,
            payload_uri,
            PDF_USER_PASSWORD,
            policy=OFFLINE_POLICY,
        )
        assert report.scope == "file"
        assert report.encrypted is True
        assert report.file_hash_matches is True
        assert report.qr_matches_signature is True
        assert report.verified is True
        window.clear_files()
        assert window._last_receipt_password is None
        assert window._last_verified_output is None

    def test_skipped_or_failed_verification_hides_receipt_action(
        self,
        window: MainWindow,
        tmp_path: Path,
    ) -> None:
        pdf = _make_pdf(tmp_path / "skipped.pdf")
        output = tmp_path / "skipped_signed.pdf"
        output.write_bytes(b"%PDF-1.4 simulated")
        window.file_list.add_file(pdf)
        window._active_sign_files = [pdf]
        window._active_preflight_failed = {}
        window._on_sign_finished(
            SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=output,
                        verified=None,
                        verification_message="Verification skipped: suppressed",
                    )
                ],
                dry_run=False,
            )
        )
        assert window.job_panel.receipt_available is False
        assert window.job_panel.save_receipt_button.isHidden()
        assert not window.save_receipt_action.isEnabled()
        assert window.save_verification_receipt() is None


class TestValidationDialogReceipt:
    def test_signed_trusted_dialog_saves_receipt_scope_file(
        self,
        qapp,
        signed_document: SimpleNamespace,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        result = signed_document.validation_result
        assert result.all_trusted is True
        dialog = ValidationDialog(result=result)
        try:
            assert dialog.receipt_button is not None
            assert dialog.receipt_button.text() == "Save verification receipt…"
            assert dialog.receipt_button.accessibleName() == "Save verification receipt…"
            assert dialog.receipt_button.accessibleDescription()
            chosen = tmp_path / "validation_receipt.pdf"
            calls: list[tuple[str, str, str]] = []

            def fake_save(parent, caption, directory, file_filter):
                calls.append((caption, directory, file_filter))
                return (str(chosen), file_filter)

            monkeypatch.setattr(validation_module.QFileDialog, "getSaveFileName", fake_save)
            signed_bytes = signed_document.output.read_bytes()
            dialog.receipt_button.click()

            assert len(calls) == 1
            assert calls[0][1] == str(signed_document.output.with_name("source_signed_receipt.pdf"))
            assert chosen.is_file()
            assert dialog.last_saved_receipt == chosen
            assert signed_document.output.read_bytes() == signed_bytes
            text = _receipt_text(chosen)
            assert "GUI Receipt Signer" in text
            assert "TRUSTED" in text
            payload_uri = extract_receipt_qr_payload(chosen)
            assert payload_uri is not None
            payload = parse_qr_payload(payload_uri)
            assert isinstance(payload, QRPayload)
            assert payload.scope == "file"
            report = verify_qr_payload(
                signed_document.output,
                payload,
                policy=OFFLINE_POLICY,
            )
            assert report.scope == "file"
            assert report.file_hash_matches is True
            assert report.qr_matches_signature is True
            assert report.verified is True
        finally:
            dialog.deleteLater()

    def test_receipt_button_hidden_without_signed_trust_info(
        self,
        qapp,
    ) -> None:
        unsigned = ValidationResult(
            file_path=Path("/documents/unsigned.pdf"),
            is_signed=False,
            signature_count=0,
            all_valid=False,
            signatures=[],
        )
        error = ValidationResult(
            file_path=Path("/documents/error.pdf"),
            is_signed=False,
            signature_count=0,
            all_valid=False,
            signatures=[],
            error="Corrupt PDF",
        )
        untrusted_sig = SignatureInfo(
            signer_name="Untrusted",
            signer_email=None,
            signing_time=datetime(2025, 1, 1, tzinfo=UTC),
            is_timestamp_valid=False,
            certificate_issuer="Unknown CA",
            certificate_serial="1",
            certificate_valid_from=datetime(2024, 1, 1, tzinfo=UTC),
            certificate_valid_to=datetime(2027, 1, 1, tzinfo=UTC),
            status=SignatureStatus.INTACT_UNTRUSTED,
            status_message="Signer certificate is not trusted",
            field_name="Signature1",
            covers_whole_document=True,
            is_modification_allowed=False,
            page_number=1,
            trusted=False,
            integrity_ok=True,
            timestamp_trusted=False,
        )
        untrusted = ValidationResult(
            file_path=Path("/documents/untrusted.pdf"),
            is_signed=True,
            signature_count=1,
            all_valid=False,
            all_trusted=False,
            signatures=[untrusted_sig],
        )
        for result in (None, unsigned, error, untrusted):
            dialog = ValidationDialog(result=result)
            try:
                assert dialog.receipt_button is None
            finally:
                dialog.deleteLater()

    def test_receipt_cancel_and_error_warning(
        self,
        qapp,
        signed_document: SimpleNamespace,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        dialog = ValidationDialog(result=signed_document.validation_result)
        try:
            assert dialog.receipt_button is not None
            monkeypatch.setattr(
                validation_module.QFileDialog,
                "getSaveFileName",
                lambda *args, **kwargs: ("", ""),
            )
            dialog.receipt_button.click()
            assert dialog.last_saved_receipt is None

            warnings: list[tuple] = []
            monkeypatch.setattr(
                validation_module.QMessageBox,
                "warning",
                lambda *args, **kwargs: warnings.append(args) or QMessageBox.StandardButton.Ok,
            )
            chosen = tmp_path / "dialog_failure.pdf"
            monkeypatch.setattr(
                validation_module.QFileDialog,
                "getSaveFileName",
                lambda *args, **kwargs: (str(chosen), "PDF files (*.pdf)"),
            )
            monkeypatch.setattr(
                validation_module,
                "build_verification_receipt",
                lambda *a, **k: (_ for _ in ()).throw(
                    VerificationReceiptError("dialog receipt boom")
                ),
            )
            dialog.receipt_button.click()
            assert len(warnings) == 1
            assert warnings[0][1] == "Verification receipt"
            assert "Could not save verification receipt: dialog receipt boom" in warnings[0][2]
            assert not chosen.exists()
        finally:
            dialog.deleteLater()

    def test_encrypted_validation_dialog_uses_password_for_receipt(
        self,
        qapp,
        encrypted_signed_document: SimpleNamespace,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        dialog = ValidationDialog(
            result=encrypted_signed_document.validation_result,
            password=PDF_USER_PASSWORD,
        )
        try:
            assert dialog.receipt_button is not None
            chosen = tmp_path / "encrypted_validation_receipt.pdf"
            monkeypatch.setattr(
                validation_module.QFileDialog,
                "getSaveFileName",
                lambda *args, **kwargs: (str(chosen), "PDF files (*.pdf)"),
            )
            dialog.receipt_button.click()
            assert chosen.is_file()
            assert PDF_USER_PASSWORD.encode() not in chosen.read_bytes()
            text = _receipt_text(chosen)
            assert "Encrypted PDF" in text
            payload_uri = extract_receipt_qr_payload(chosen)
            assert payload_uri is not None
            report = verify_qr_payload(
                encrypted_signed_document.output,
                payload_uri,
                PDF_USER_PASSWORD,
                policy=OFFLINE_POLICY,
            )
            assert report.scope == "file"
            assert report.encrypted is True
            assert report.file_hash_matches is True
            assert report.qr_matches_signature is True
            assert report.verified is True
        finally:
            dialog.deleteLater()


class TestReceiptReviewFixes:
    def test_multi_signature_validation_dialog_saves_receipt_for_selected_signature(
        self,
        qapp,
        tmp_path: Path,
        p12_signer,
        trusted_ca: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        _patch_signer(monkeypatch, tmp_path)
        _patch_validator_trust(monkeypatch, trusted_ca)
        source = _make_pdf(tmp_path / "multi_source.pdf")
        first = _sign_plain_pdf(
            source,
            tmp_path / "multi_first.pdf",
            p12_signer,
            field_name="Sig1",
        )
        multi = _sign_plain_pdf(
            first,
            tmp_path / "multi_signed.pdf",
            p12_signer,
            field_name="Sig2",
        )
        result = PDFValidator(policy=OFFLINE_POLICY).validate(multi)
        assert len(result.signatures) == 2
        assert all(sig.trusted for sig in result.signatures)
        target_field = result.signatures[0].field_name

        dialog = ValidationDialog(result=result)
        try:
            assert dialog.receipt_button is not None
            chosen = tmp_path / "multi_receipt.pdf"
            monkeypatch.setattr(
                validation_module.QFileDialog,
                "getSaveFileName",
                lambda *args, **kwargs: (str(chosen), "PDF files (*.pdf)"),
            )
            signed_bytes = multi.read_bytes()
            dialog.receipt_button.click()
            assert chosen.is_file()
            assert dialog.last_saved_receipt == chosen
            assert multi.read_bytes() == signed_bytes
            text = _receipt_text(chosen)
            assert target_field in text
            assert "TRUSTED" in text
            payload_uri = extract_receipt_qr_payload(chosen)
            assert payload_uri is not None
            payload = parse_qr_payload(payload_uri)
            assert isinstance(payload, QRPayload)
            assert payload.field_name == target_field
            assert payload.scope == "file"
            report = verify_qr_payload(
                multi,
                payload,
                policy=OFFLINE_POLICY,
            )
            assert report.scope == "file"
            assert report.field_name == target_field
            assert report.file_hash_matches is True
            assert report.qr_matches_signature is True
            assert report.signature_valid is True
            assert report.verified is True
        finally:
            dialog.deleteLater()

    def test_untrusted_verified_signing_receipt_is_honest(
        self,
        window: MainWindow,
        signed_document: SimpleNamespace,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        _patch_validator_trust(monkeypatch, None)
        verification = verify_signed_output(signed_document.output)
        assert verification.valid is True
        assert verification.trusted is False
        assert verification.status == SignatureStatus.INTACT_UNTRUSTED
        untrusted_document = SimpleNamespace(
            source=signed_document.source,
            output=signed_document.output,
            verification=verification,
        )
        _finish_signing(
            window,
            untrusted_document,
            warnings=["Signature intact, certificate untrusted"],
        )
        assert window.job_panel.receipt_available is True
        assert window.save_receipt_action.isEnabled()
        chosen = tmp_path / "untrusted_gui_receipt.pdf"
        monkeypatch.setattr(
            main_window_module.QFileDialog,
            "getSaveFileName",
            lambda *args, **kwargs: (str(chosen), "PDF files (*.pdf)"),
        )
        signed_bytes = signed_document.output.read_bytes()
        window.job_panel.save_receipt_button.click()
        assert chosen.is_file()
        assert signed_document.output.read_bytes() == signed_bytes
        text = _receipt_text(chosen)
        assert "NOT TRUSTED" in text
        assert "NOT VERIFIED" in text
        assert "TRUSTED" not in text.replace("NOT TRUSTED", "")
        assert "VERIFIED" not in text.replace("NOT VERIFIED", "")
        assert "Signature intact, certificate untrusted" in text
        payload_uri = extract_receipt_qr_payload(chosen)
        assert payload_uri is not None
        report = verify_qr_payload(
            signed_document.output,
            payload_uri,
            policy=OFFLINE_POLICY,
        )
        assert report.scope == "file"
        assert report.file_hash_matches is True
        assert report.qr_matches_signature is True
        assert report.signature_valid is False
        assert report.verified is False

    def test_receipt_context_cleared_on_cancel_and_file_removal(
        self,
        window: MainWindow,
        encrypted_signed_document: SimpleNamespace,
        monkeypatch: pytest.MonkeyPatch,
        tmp_path: Path,
    ) -> None:
        _finish_signing(
            window,
            encrypted_signed_document,
            password=PDF_USER_PASSWORD,
        )
        assert window.job_panel.receipt_available is True
        assert window._last_receipt_password == PDF_USER_PASSWORD
        window._on_cancel_signing()
        assert window._last_verified_output is None
        assert window._last_receipt_verification is None
        assert window._last_receipt_password is None
        assert window.job_panel.receipt_available is False
        assert window.job_panel.save_receipt_button.isHidden()
        assert not window.save_receipt_action.isEnabled()

        source = _make_pdf(tmp_path / "removed_source.pdf")
        output = tmp_path / "removed_signed.pdf"
        output.write_bytes(b"%PDF-1.4 signed")
        verification = SimpleNamespace(
            checked=True,
            signature_field=None,
            valid=True,
            trusted=True,
            pades_level=PAdESLevel.B_B,
            status=SignatureStatus.VALID,
            reasons=(),
            error=None,
            warnings=(),
        )
        new_doc = SimpleNamespace(source=source, output=output, verification=verification)
        _finish_signing(window, new_doc)
        assert window.job_panel.receipt_available is True
        assert output in window.file_list.get_files()
        window.file_list.remove_file(output)
        assert window._last_verified_output is None
        assert window._last_receipt_password is None
        assert window.job_panel.receipt_available is False
        assert not window.save_receipt_action.isEnabled()
