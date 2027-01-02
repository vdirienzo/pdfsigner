"""End-to-end tests for the PySide6 GUI (headless offscreen).

Covers main-window launch, file loading, background token certificate
reading, dry-run signing with progress/result handling, validation and
error messaging. Widgets are real Qt widgets; only token/signing boundaries
are replaced where a physical token would be required.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

import fitz  # PyMuPDF
import pytest
from PySide6.QtWidgets import QApplication, QDialog, QMessageBox

from pdfsigner.config.settings import Settings
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.exceptions import TokenNotFoundError
from pdfsigner.gui.dialogs.progress_dialog import ProgressDialog
from pdfsigner.gui.models import CertificateChoice
from pdfsigner.gui.recent_files import RecentFilesStore
from pdfsigner.gui.signature_options import SignatureOptionsResult


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance()
    if app is None:
        app = QApplication([])
    yield app


def _wait_until(qapp, predicate, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        qapp.processEvents()
        if predicate():
            return True
        time.sleep(0.015)
    qapp.processEvents()
    return bool(predicate())


def _make_pdf(path: Path, text: str = "PDFSigner E2E") -> Path:
    doc = fitz.open()
    page = doc.new_page(width=595, height=842)
    page.insert_text((72, 72), text, fontsize=18)
    doc.save(path)
    doc.close()
    return path


def _fake_certificates() -> list[CertificateChoice]:
    return [
        CertificateChoice(
            label="E2E Signer",
            display_name="E2E Signer",
            subject="CN=E2E Signer,O=PDFSigner Tests",
            issuer="CN=Test CA,O=PDFSigner Tests",
            serial_number="E2E123",
            not_before="2024-01-01T00:00:00+00:00",
            not_after="2032-01-01T00:00:00+00:00",
            pkcs11_id=b"E2E-CERT-ID",
            days_until_expiry=900,
        )
    ]


class FastMockBatchManager:
    """Real MockBatchManager with zero artificial delay for fast tests."""

    def __init__(self, *args, **kwargs):
        from pdfsigner.core.mock import MockBatchManager

        self._inner = MockBatchManager(*args, **kwargs)

    def sign_batch(self, **kwargs):
        self._inner.delay = 0.0
        return self._inner.sign_batch(**kwargs)


@pytest.fixture
def sample_pdf(tmp_path: Path) -> Path:
    return _make_pdf(tmp_path / "sample.pdf")


@pytest.fixture
def multiple_pdfs(tmp_path: Path) -> list[Path]:
    return [_make_pdf(tmp_path / f"batch_{index}.pdf", f"Batch {index}") for index in range(3)]


@pytest.fixture
def mock_settings(tmp_path: Path, monkeypatch, qapp):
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
        signature_template="default",
    )
    monkeypatch.setattr("pdfsigner.config.settings._settings", settings)
    monkeypatch.setattr(
        "pdfsigner.gui.workers.load_certificates",
        lambda **kwargs: _fake_certificates(),
    )
    monkeypatch.setattr("pdfsigner.gui.services.MockBatchManager", FastMockBatchManager)
    store = RecentFilesStore(path=tmp_path / "recent.json")
    monkeypatch.setattr("pdfsigner.gui.main_window.get_recent_files_store", lambda: store)
    return settings


@pytest.fixture
def errors(monkeypatch):
    captured: list[tuple[str, str]] = []

    def _critical(parent, title, message, *args, **kwargs):
        captured.append((title, message))
        return QMessageBox.StandardButton.Ok

    monkeypatch.setattr("pdfsigner.gui.main_window.QMessageBox.critical", staticmethod(_critical))
    return captured


@pytest.fixture
def window(mock_settings, errors, qapp):
    from pdfsigner.gui.main_window import MainWindow

    win = MainWindow()
    assert _wait_until(
        qapp,
        lambda: not win._cert_loading and win.cert_selector.selected_certificate() is not None,
    )
    yield win
    win.close()
    win.deleteLater()
    qapp.processEvents()


class TestMainWindowLaunch:
    def test_main_window_launches_with_core_widgets(self, window):
        assert window.windowTitle() == "PDFSigner"
        assert window.file_list is not None
        assert window.cert_selector is not None
        assert window.sign_button is not None
        assert window.validate_button is not None
        assert window.info_label is not None
        assert window.progress_bar is window.job_panel.progress_bar
        assert window.sign_action.text() == "Sign PDFs…"
        assert window.validate_action.text() == "Validate Signatures"
        assert not hasattr(window, "open_header_button")
        assert window.add_button.text() == "Add PDFs…"
        assert not hasattr(window.file_list.empty_state, "add_button")
        assert not hasattr(window.file_list, "add_requested")

    def test_main_window_has_workflow_methods(self, window):
        assert callable(window.sign_files)
        assert callable(window.validate_files)
        assert callable(window.refresh_certificates)
        assert callable(window.show_file_chooser)
        assert callable(window.show_settings)

    def test_window_size_and_dry_run_indicator(self, window):
        assert window.width() >= 760
        assert window.height() >= 540
        assert not window.dry_run_badge.isHidden()
        assert "dry-run" in window.dry_run_badge.text().lower()

    def test_accessibility_names_present(self, window):
        assert window.file_list.accessibleName()
        assert window.cert_selector.accessibleName()
        assert window.file_list.accessibleDescription()

    def test_signing_desk_panels_and_initial_summary(self, window):
        assert window.file_panel.objectName() == "filePanel"
        assert window.rail_panel.objectName() == "railPanel"
        assert window.brand_tile.objectName() == "brandTile"
        assert window.rail_panel.isAncestorOf(window.job_panel)
        assert window.rail_panel.isAncestorOf(window.progress_bar)
        assert not window.statusBar().isAncestorOf(window.progress_bar)
        assert window.job_panel.objectName() == "jobPanel"
        assert window.job_panel.status == "idle"
        assert window.job_panel.message_label.text() == "Add PDF files to get started."
        assert window.toast.objectName() == "toast"


class TestFileLoading:
    def test_add_nonpdf_files_ignored(self, window, tmp_path):
        txt = tmp_path / "notes.txt"
        txt.write_text("plain text")
        window.add_files([str(txt)])
        assert window.file_list.get_file_count() == 0
        assert window.info_label.text() == "Drag PDF files here"

    def test_add_multiple_pdfs_updates_info_and_buttons(self, window, multiple_pdfs):
        window.add_files([str(path) for path in multiple_pdfs])
        assert window.file_list.get_files() == multiple_pdfs
        assert window.file_list.get_file_count() == 3
        assert "3 file(s) selected" in window.info_label.text()
        assert window.sign_button.isEnabled()
        assert window.validate_button.isEnabled()

    def test_remove_and_clear_keep_ui_in_sync(self, window, multiple_pdfs):
        window.add_files([str(path) for path in multiple_pdfs])
        window.file_list.remove_file(multiple_pdfs[1])
        assert window.file_list.get_files() == [multiple_pdfs[0], multiple_pdfs[2]]
        assert "2 file(s) selected" in window.info_label.text()
        window.clear_files()
        assert window.file_list.get_file_count() == 0
        assert window.info_label.text() == "Drag PDF files here"
        assert not window.sign_button.isEnabled()


class TestCertificateFlow:
    def test_dry_run_certificates_load_in_background(self, window):
        assert window.cert_selector.combo.count() == 1
        selected = window.cert_selector.selected_certificate()
        assert selected is not None
        assert selected.display_name == "E2E Signer"
        assert "E2E Signer" in window.cert_selector.details_label.text()

    def test_refresh_certificates_reloads(self, window, mock_settings, qapp, monkeypatch):
        calls = {"count": 0}

        def fake_loader(**kwargs):
            calls["count"] += 1
            return _fake_certificates()

        monkeypatch.setattr("pdfsigner.gui.workers.load_certificates", fake_loader)
        window.refresh_certificates()
        assert _wait_until(
            qapp,
            lambda: not window._cert_loading and calls["count"] == 1,
        )
        assert window.cert_selector.combo.count() == 1

    def test_missing_token_shows_clear_error(
        self, window, mock_settings, errors, qapp, monkeypatch
    ):
        window.settings.dry_run = False
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")

        def fail_loader(**kwargs):
            raise TokenNotFoundError(
                "No PKCS#11 library found. Verify that your token driver is installed."
            )

        monkeypatch.setattr("pdfsigner.gui.workers.load_certificates", fail_loader)
        window.refresh_certificates()
        assert _wait_until(qapp, lambda: not window._cert_loading and bool(errors))
        assert errors[0][0] == "Token error"
        assert "No PKCS#11 library found" in errors[0][1]
        assert window.cert_selector.combo.count() == 0
        assert "No PKCS#11 library found" in window.cert_selector.details_label.text()


class TestDryRunSigningFlow:
    def _patch_options(self, monkeypatch, visible: bool = True, metadata=None):
        appearance = SignatureAppearance(
            visible=visible,
            page="last",
            position_preference=PositionPreference.BOTTOM_RIGHT,
        )
        result = SignatureOptionsResult(
            appearance=appearance,
            template="default" if visible else "",
            metadata=metadata
            or {"reason": "Approval", "location": "Buenos Aires", "contact_info": "a@b.c"},
        )

        class FakeOptionsDialog:
            def __init__(self, *args, **kwargs):
                pass

            def exec(self):
                return QDialog.DialogCode.Accepted

            def get_result(self):
                return result

        monkeypatch.setattr("pdfsigner.gui.main_window.SignatureOptionsDialog", FakeOptionsDialog)
        return result

    def test_dry_run_signing_flow_single_file(
        self, window, mock_settings, sample_pdf, errors, qapp, monkeypatch
    ):
        self._patch_options(monkeypatch)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        window.add_files([str(sample_pdf)])
        window.sign_button.click()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
        )
        output = sample_pdf.parent / "sample_signed.pdf"
        assert output.exists()
        assert window.file_list.get_status(sample_pdf) == "signed"
        assert "sample_signed.pdf" in window.file_list.get_message(sample_pdf)
        assert window.findChild(ProgressDialog) is None
        assert not hasattr(window, "_progress_dialog")
        assert window.file_list.get_status(output) == "warning"
        assert window.job_panel.busy is False
        assert window.job_panel.status == "warning"
        assert window.job_panel.message_label.text() == "Signed 1 file(s); verification skipped"
        assert "Verification skipped: dry-run mode" in window.job_panel.warnings_label.text()
        assert not window.job_panel.warnings_label.isHidden()
        assert not window.job_panel.open_folder_button.isHidden()
        assert "Signed 1 file(s); verification skipped" in window.statusBar().currentMessage()
        assert window.toast.message_label.text() == "Signed 1 file(s); verification skipped"
        assert window.toast.property("tone") == "warning"
        assert errors == []

    def test_dry_run_signing_batch(
        self, window, mock_settings, multiple_pdfs, errors, qapp, monkeypatch
    ):
        self._patch_options(monkeypatch)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        window.add_files([str(path) for path in multiple_pdfs])
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=10.0,
        )
        assert len(errors) == 0
        for pdf in multiple_pdfs:
            assert (pdf.parent / f"{pdf.stem}_signed.pdf").exists()
            assert window.file_list.get_status(pdf) == "signed"
        assert window.job_panel.busy is False
        assert window.job_panel.status == "warning"
        assert window.job_panel.message_label.text() == "Signed 3 file(s); verification skipped"
        assert "Verification skipped: dry-run mode" in window.job_panel.warnings_label.text()
        assert not window.job_panel.warnings_label.isHidden()
        assert window.toast.property("tone") == "warning"
        assert not window.job_panel.open_folder_button.isHidden()
        assert "Signed 3 file(s); verification skipped" in window.statusBar().currentMessage()

    def test_signing_passes_options_and_metadata_to_core_request(
        self, window, mock_settings, sample_pdf, qapp, monkeypatch
    ):
        result = self._patch_options(
            monkeypatch,
            metadata={"reason": "Approved", "location": "CABA", "contact_info": "sign@example.com"},
        )
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "9876")
        captured = {}

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            from pdfsigner.gui.models import SignFileResult, SignOutcome

            captured["request"] = request
            captured["pin"] = request.pin
            if progress_callback:
                from pdfsigner.gui.models import ProgressInfo

                progress_callback(
                    ProgressInfo(
                        total=1,
                        completed=1,
                        failed=0,
                        current_file=sample_pdf.name,
                        current_path=sample_pdf,
                        percentage=100.0,
                        status="success",
                    )
                )
            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=sample_pdf,
                        output_path=sample_pdf.parent / "sample_signed.pdf",
                    )
                ],
                dry_run=True,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        window.add_files([str(sample_pdf)])
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
        )
        request = captured["request"]
        assert captured["pin"] == "9876"
        assert request.dry_run is True
        assert request.template == result.template
        assert request.reason == "Approved"
        assert request.location == "CABA"
        assert request.contact_info == "sign@example.com"
        assert request.appearance == result.appearance
        assert request.cert_id == b"E2E-CERT-ID"
        assert window.file_list.get_status(sample_pdf) == "signed"

    def test_signing_failure_shows_message_and_marks_files(
        self, window, mock_settings, sample_pdf, errors, qapp, monkeypatch
    ):
        self._patch_options(monkeypatch)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")

        def fail_sign(*args, **kwargs):
            raise RuntimeError("Incorrect PIN")

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fail_sign)
        window.add_files([str(sample_pdf)])
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
        )
        assert window.file_list.get_status(sample_pdf) == "error"
        assert errors
        assert errors[0][0] == "Token error"
        assert "Incorrect PIN" in errors[0][1]
        assert window.job_panel.busy is False
        assert window.job_panel.status == "failed"
        assert "Incorrect PIN" in window.job_panel.message_label.text()


class TestValidationFlow:
    def test_validation_reports_no_signatures_for_plain_pdf(self, window, sample_pdf, qapp, errors):
        window.add_files([str(sample_pdf)])
        # Wait for background scan first so validation starts cleanly.
        _wait_until(qapp, lambda: not window._scan_running)
        window.validate_button.click()
        assert _wait_until(
            qapp,
            lambda: not window._validation_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
        )
        assert window.file_list.get_status(sample_pdf) == "pending"
        assert "No signatures" in window.file_list.get_message(sample_pdf)
        assert "no signatures" in window.statusBar().currentMessage().lower()
        assert window.job_panel.busy is False
        assert window.job_panel.status == "done"
        assert "no signatures" in window.job_panel.message_label.text().lower()
        assert errors == []

    def test_validation_details_dialog_opens_from_details_button(
        self, window, sample_pdf, qapp, monkeypatch
    ):
        from pdfsigner.core.validator.pdf_validator import ValidationResult

        window.add_files([str(sample_pdf)])
        _wait_until(qapp, lambda: not window._scan_running)
        result = ValidationResult(
            file_path=sample_pdf,
            is_signed=False,
            signature_count=0,
            all_valid=True,
            signatures=[],
        )
        window._validation_cache[sample_pdf] = result
        opened = []

        class FakeValidationDialog:
            def __init__(self, parent=None, result=None):
                opened.append(result)

            def exec(self):
                return QDialog.DialogCode.Accepted

        monkeypatch.setattr("pdfsigner.gui.main_window.ValidationDialog", FakeValidationDialog)
        window._on_file_info_requested(sample_pdf)
        assert opened == [result]


class TestAboutHelpAndPreferences:
    def test_about_help_shortcuts_dialogs_open(self, window, monkeypatch):
        from pdfsigner.gui.dialogs.about_dialog import AboutDialog
        from pdfsigner.gui.dialogs.help_dialog import HelpDialog
        from pdfsigner.gui.dialogs.shortcuts_dialog import ShortcutsDialog

        for cls in (AboutDialog, HelpDialog, ShortcutsDialog):
            dialog = cls(window)
            assert dialog.windowTitle()
            dialog.close()
            dialog.deleteLater()

    def test_preferences_dialog_constructs(self, window):
        from pdfsigner.gui.dialogs.settings_dialog import SettingsDialog

        dialog = SettingsDialog(window)
        assert "Preferences" in dialog.windowTitle() or "Settings" in dialog.windowTitle()
        updates = dialog.collect_updates()
        assert "theme" in updates
        assert "nss_db_path" in updates
        dialog.close()
        dialog.deleteLater()
