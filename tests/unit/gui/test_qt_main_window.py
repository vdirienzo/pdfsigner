"""Tests for the PySide6 MainWindow workflows (offscreen)."""

from __future__ import annotations

import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import fitz
import pytest
from PySide6.QtCore import QMimeData, QPointF, Qt, QUrl
from PySide6.QtGui import QCloseEvent, QDropEvent, QKeySequence
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QMessageBox,
    QPushButton,
    QSizePolicy,
    QToolBar,
    QToolButton,
)

from pdfsigner import __version__
from pdfsigner.config.settings import Settings
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.token.pin_cache import clear_global_cache, get_pin_cache
from pdfsigner.core.validator.pdf_validator import (
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.gui.dialogs.conflict_dialog import ConflictChoice, ConflictDialog
from pdfsigner.gui.dialogs.password_dialog import PasswordDialog
from pdfsigner.gui.dialogs.progress_dialog import ProgressDialog
from pdfsigner.gui.models import CertificateChoice
from pdfsigner.gui.recent_files import RecentFilesStore
from pdfsigner.gui.signature_options import SignatureOptionsResult
from pdfsigner.gui.widgets.job_panel import JobPanel

pytestmark = pytest.mark.gui


def _make_pdf(path: Path, pages: int = 1) -> Path:
    doc = fitz.open()
    for index in range(pages):
        page = doc.new_page(width=400, height=600)
        page.insert_text((72, 72), f"PDF page {index + 1}")
    doc.save(path)
    doc.close()
    return path


def _make_encrypted_pdf(path: Path, password: str = "pdf-secret") -> Path:  # noqa: S107
    doc = fitz.open()
    page = doc.new_page(width=400, height=600)
    page.insert_text((72, 72), "Encrypted PDF")
    doc.save(
        path,
        encryption=fitz.PDF_ENCRYPT_AES_256,
        owner_pw="owner-secret",
        user_pw=password,
    )
    doc.close()
    return path


def _wait_until(qapp, predicate, timeout: float = 6.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        qapp.processEvents()
        if predicate():
            return True
        time.sleep(0.015)
    qapp.processEvents()
    return bool(predicate())


def _fake_certificates() -> list[CertificateChoice]:
    future = "2030-01-01T00:00:00+00:00"
    past = "2024-01-01T00:00:00+00:00"
    return [
        CertificateChoice(
            label="Test Signer",
            display_name="Test Signer",
            subject="CN=Test Signer,O=PDFSigner Tests",
            issuer="CN=Test CA,O=PDFSigner Tests",
            serial_number="ABC123",
            not_before=past,
            not_after=future,
            pkcs11_id=b"TEST-CERT-ID",
            days_until_expiry=365,
        ),
        CertificateChoice(
            label="Second Signer",
            display_name="Second Signer",
            subject="CN=Second Signer,O=PDFSigner Tests",
            issuer="CN=Test CA,O=PDFSigner Tests",
            serial_number="DEF456",
            not_before=past,
            not_after=future,
            pkcs11_id=b"SECOND-ID",
            days_until_expiry=30,
            is_expiring_soon=True,
        ),
    ]


@pytest.fixture
def gui_env(qapp, tmp_path, monkeypatch):
    """Isolated dry-run settings, fast core mocks and recent store."""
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
    store = RecentFilesStore(path=tmp_path / "recent.json")
    monkeypatch.setattr("pdfsigner.gui.main_window.get_recent_files_store", lambda: store)
    monkeypatch.setattr(
        "pdfsigner.gui.main_window.QMessageBox.critical",
        lambda *args, **kwargs: QMessageBox.StandardButton.Ok,
    )
    return settings, store, qapp


@pytest.fixture
def make_window(gui_env):
    created = []

    def _factory(initial_files=None):
        from pdfsigner.gui.main_window import MainWindow

        window = MainWindow(initial_files=initial_files)
        created.append(window)
        _wait_until(
            gui_env[2],
            lambda: not window._cert_loading
            and window.cert_selector.selected_certificate() is not None,
        )
        return window

    yield _factory
    for window in created:
        window.close()
        window.deleteLater()
        gui_env[2].processEvents()


class TestJobPanel:
    def test_initial_idle_state(self, qapp):
        panel = JobPanel()
        try:
            assert panel.objectName() == "jobPanel"
            assert panel.status == "idle"
            assert panel.busy is False
            assert panel.property("status") == "idle"
            assert panel.progress_bar.isHidden()
            assert panel.cancel_button.isHidden()
            assert panel.open_folder_button.isHidden()
            assert panel.dismiss_button.isHidden()
            assert panel.message_label.text()
            assert panel.accessibleName()
            assert panel.accessibleDescription()
            assert panel.progress_bar.accessibleName()
            assert panel.cancel_button.accessibleName()
            assert panel.open_folder_button.accessibleName()
            assert panel.dismiss_button.accessibleName()
            assert not panel.cancel_button.icon().isNull()
            assert not panel.open_folder_button.icon().isNull()
            assert not panel.dismiss_button.icon().isNull()
        finally:
            panel.deleteLater()

    def test_show_idle_uses_custom_hint_and_reset_clears(self, qapp):
        panel = JobPanel()
        try:
            panel.show_idle("Add PDF files to get started.")
            assert panel.status == "idle"
            assert panel.message_label.text() == "Add PDF files to get started."
            assert panel.title_label.text()
            panel.start("Signing 2 file(s)", 2)
            panel.reset()
            assert panel.status == "idle"
            assert panel.busy is False
            assert panel.progress_bar.isHidden()
            assert panel.cancel_button.isHidden()
            assert panel.open_folder_button.isHidden()
            assert panel.dismiss_button.isHidden()
            assert panel.property("status") == "idle"
        finally:
            panel.deleteLater()

    def test_busy_progress_and_cancel_signal(self, qapp):
        panel = JobPanel()
        try:
            cancelled: list[bool] = []
            panel.cancel_requested.connect(lambda: cancelled.append(True))
            panel.start("Signing 3 file(s)", 3)
            assert panel.status == "busy"
            assert panel.busy is True
            assert panel.property("status") == "busy"
            assert panel.title_label.text() == "Signing 3 file(s)"
            assert not panel.progress_bar.isHidden()
            assert panel.progress_bar.value() == 0
            assert not panel.cancel_button.isHidden()
            assert panel.cancel_button.isEnabled()
            assert panel.open_folder_button.isHidden()
            assert panel.dismiss_button.isHidden()

            panel.set_progress(45, "Signing: contract.pdf")
            assert panel.progress_bar.value() == 45
            assert panel.message_label.text() == "Signing: contract.pdf"
            panel.set_progress(-10)
            assert panel.progress_bar.value() == 0
            panel.set_progress(250)
            assert panel.progress_bar.value() == 100

            panel.cancel_button.click()
            assert cancelled == [True]
        finally:
            panel.deleteLater()

    def test_start_without_cancel_hides_cancel_and_ignores_click(self, qapp):
        panel = JobPanel()
        try:
            cancelled: list[bool] = []
            panel.cancel_requested.connect(lambda: cancelled.append(True))
            panel.start("Validating 2 file(s)", 2, cancellable=False)
            assert panel.busy is True
            assert panel.status == "busy"
            assert panel.cancel_button.isHidden()
            panel._on_cancel_clicked()
            assert cancelled == []
            assert panel.cancel_button.isEnabled()

            panel.start("Signing 2 file(s)", 2)
            assert not panel.cancel_button.isHidden()
            panel.cancel_button.click()
            assert cancelled == [True]
            assert not panel.cancel_button.isEnabled()
        finally:
            panel.deleteLater()

    def test_finish_states_and_signals(self, qapp, tmp_path):
        panel = JobPanel()
        try:
            opened: list[object] = []
            dismissed: list[bool] = []
            panel.open_folder_requested.connect(opened.append)
            panel.dismissed.connect(lambda: dismissed.append(True))

            panel.start("Signing 1 file(s)", 1)
            panel.set_progress(100)
            panel.finish("success", "Signed 1 file(s) successfully", folder=tmp_path, status="done")
            assert panel.busy is False
            assert panel.status == "done"
            assert panel.property("status") == "success"
            assert panel.message_label.text() == "Signed 1 file(s) successfully"
            assert not panel.open_folder_button.isHidden()
            assert not panel.dismiss_button.isHidden()
            assert panel.cancel_button.isHidden()
            assert panel.progress_bar.isHidden()
            panel.open_folder_button.click()
            assert opened == [tmp_path]
            panel.dismiss_button.click()
            assert dismissed == [True]

            panel.finish("warning", "Signing cancelled", status="cancelled")
            assert panel.status == "cancelled"
            assert panel.property("status") == "warning"
            assert panel.open_folder_button.isHidden()
            assert not panel.dismiss_button.isHidden()

            panel.finish("error", "Signed 0 of 1 file(s); 1 failed", status="failed")
            assert panel.status == "failed"
            assert panel.property("status") == "error"
            assert panel.open_folder_button.isHidden()

            panel.finish("info", "Validation complete: no signatures found")
            assert panel.status == "done"
            assert panel.property("status") == "info"
            assert panel.open_folder_button.isHidden()
        finally:
            panel.deleteLater()

    def test_finish_rejects_unknown_tone(self, qapp):
        panel = JobPanel()
        try:
            with pytest.raises(ValueError):
                panel.finish("purple", "Nope")
        finally:
            panel.deleteLater()


class TestMainWindowStructure:
    def test_window_and_core_widgets_exist(self, make_window):
        window = make_window()
        assert window.windowTitle() == "PDFSigner"
        assert window.file_list is not None
        assert window.cert_selector is not None
        assert window.sign_button is not None
        assert window.validate_button is not None
        assert window.info_label is not None
        assert window.progress_bar is window.job_panel.progress_bar
        assert window.rail_panel is not None
        assert window.job_panel is not None
        assert not window.dry_run_badge.isHidden()

    def test_menu_actions_and_shortcuts(self, make_window):
        window = make_window()
        assert window.open_action.shortcut() == QKeySequence("Ctrl+O")
        assert window.sign_action.shortcut() == QKeySequence("Ctrl+S")
        assert window.validate_action.shortcut() == QKeySequence("Ctrl+Shift+V")
        assert window.refresh_action.shortcut() == QKeySequence("F5")
        assert window.settings_action.shortcut() == QKeySequence("Ctrl+,")
        assert window.shortcuts_action.shortcut() == QKeySequence("Ctrl+?")
        assert window.help_action.shortcut() == QKeySequence("F1")
        assert window.quit_action.shortcut() == QKeySequence("Ctrl+Q")
        clear_shortcuts = [seq.toString() for seq in window.clear_action.shortcuts()]
        assert "Ctrl+L" in clear_shortcuts
        assert "Del" not in clear_shortcuts
        assert "Delete" not in clear_shortcuts
        menu_titles = [action.text().replace("&", "") for action in window.menuBar().actions()]
        assert "File" in menu_titles
        assert "Edit" in menu_titles
        assert "Signatures" in menu_titles
        assert "Help" in menu_titles
        assert window.recent_menu is not None
        for action in (
            window.open_action,
            window.sign_action,
            window.validate_action,
            window.refresh_action,
            window.settings_action,
            window.help_action,
        ):
            assert not action.icon().isNull()

    def test_buttons_disabled_without_files(self, make_window):
        window = make_window()
        assert window.file_list.get_file_count() == 0
        assert not window.sign_button.isEnabled()
        assert not window.validate_button.isEnabled()
        assert not window.sign_action.isEnabled()
        assert not window.validate_action.isEnabled()
        assert window.info_label.text() == "Drag PDF files here"
        assert window.job_panel.status == "idle"
        assert window.job_panel.message_label.text() == "Add PDF files to get started."

    def test_accessibility_names(self, make_window):
        window = make_window()
        assert window.file_list.accessibleName()
        assert window.cert_selector.accessibleName()
        assert window.sign_button.accessibleName() or window.sign_button.text()
        assert window.open_action.text()
        for control in (
            window.add_button,
            window.clear_button,
            window.sign_button,
            window.validate_button,
            window.file_panel,
            window.rail_panel,
            window.job_panel,
            window.toast,
            window.refresh_header_button,
            window.settings_header_button,
            window.help_header_button,
        ):
            assert control.accessibleName()
            assert control.accessibleDescription()

    def test_two_pane_signing_desk_layout(self, make_window, qapp):
        window = make_window()
        assert window.findChild(QFrame, "filePanel") is window.file_panel
        assert window.findChild(QFrame, "railPanel") is window.rail_panel
        assert window.file_panel.objectName() == "filePanel"
        assert window.rail_panel.objectName() == "railPanel"
        assert window.brand_tile.objectName() == "brandTile"
        assert not window.brand_tile.pixmap().isNull()
        assert window.title_label.objectName() == "wordmark"
        assert window.title_label.text() == "PDFSigner"
        assert window.version_label.objectName() == "versionBadge"
        assert window.version_label.text() == f"v{__version__}"
        assert window.version_label.accessibleName() == f"PDFSigner {__version__}"
        assert __version__ in window.version_label.toolTip()
        assert window.subtitle_label.text()
        assert window.findChild(QToolBar) is None
        assert window.rail_panel.isAncestorOf(window.job_panel)
        assert window.rail_panel.isAncestorOf(window.progress_bar)
        assert window.rail_panel.isAncestorOf(window.cert_selector)
        assert window.rail_panel.isAncestorOf(window.validate_button)
        assert window.rail_panel.isAncestorOf(window.sign_button)
        assert window.rail_panel.isAncestorOf(window.status_label)
        assert not window.statusBar().isAncestorOf(window.progress_bar)
        assert window.progress_bar.isHidden()
        assert 300 <= window.rail_panel.minimumWidth() <= 340
        assert window.rail_panel.minimumWidth() == window.rail_panel.maximumWidth()
        assert window.sign_button.minimumHeight() >= 42
        assert window.sign_button.objectName() == "primaryButton"
        assert window.sign_button.property("role") == "sign"
        assert not window.sign_button.icon().isNull()
        assert not window.validate_button.icon().isNull()
        assert window.validate_button.objectName() != "primaryButton"
        for button in (
            window.refresh_header_button,
            window.settings_header_button,
            window.help_header_button,
        ):
            assert isinstance(button, QToolButton)
            assert button.objectName() == "iconButton"
            assert not button.icon().isNull()
            assert button.accessibleName()
        assert not window.add_button.icon().isNull()
        assert not window.clear_button.icon().isNull()

        window.resize(1120, 740)
        window.show()
        qapp.processEvents()
        assert window.file_panel.geometry().right() < window.rail_panel.geometry().left()
        assert window.file_panel.width() > window.rail_panel.width()

    def test_header_has_no_duplicate_open_action_button(self, make_window):
        window = make_window()
        assert not hasattr(window, "open_header_button")
        header = window.findChild(QFrame, "pageHeader")
        assert header is not None
        header_buttons = header.findChildren(QToolButton, "iconButton")
        assert len(header_buttons) == 3
        for button in header_buttons:
            assert "Open PDFs" not in button.toolTip()
            assert button.accessibleName() not in ("Open PDF files", "Add PDF files")
        open_buttons = [
            button for button in window.findChildren(QPushButton) if button.text() == "Add PDFs…"
        ]
        assert open_buttons == [window.add_button]
        file_menu = next(
            action.menu()
            for action in window.menuBar().actions()
            if action.text().replace("&", "") == "File"
        )
        assert window.open_action in file_menu.actions()
        assert window.open_action.shortcut() == QKeySequence("Ctrl+O")

    def test_responsive_minimum_and_default_size(self, make_window):
        window = make_window()
        assert window.minimumWidth() >= 820
        assert window.minimumHeight() >= 560
        assert window.width() >= 1000
        assert window.height() >= 680
        assert window.file_panel.sizePolicy().horizontalPolicy() == QSizePolicy.Policy.Expanding


class TestMainWindowFiles:
    def test_add_files_filters_dedupes_and_updates_info(self, make_window, tmp_path):
        window = make_window()
        pdf1 = _make_pdf(tmp_path / "one.pdf")
        pdf2 = _make_pdf(tmp_path / "two.PDF")
        txt = tmp_path / "notes.txt"
        txt.write_text("not a pdf")
        folder = tmp_path / "folder"
        folder.mkdir()
        pdf3 = _make_pdf(folder / "three.pdf")
        nested = folder / "nested"
        nested.mkdir()
        _make_pdf(nested / "four.pdf")

        window.add_files([str(pdf1), str(pdf2), str(txt), str(folder), str(pdf1)])
        assert window.file_list.get_files() == [pdf1, pdf2, pdf3]
        assert window.file_list.get_file_count() == 3
        assert "3 file(s) selected" in window.info_label.text()
        assert window.sign_button.isEnabled()
        assert window.validate_button.isEnabled()

        window.file_list.remove_file(pdf2)
        assert window.file_list.get_files() == [pdf1, pdf3]
        assert "2 file(s) selected" in window.info_label.text()

        window.clear_files()
        assert window.file_list.get_file_count() == 0
        assert window.info_label.text() == "Drag PDF files here"

    def test_files_dropped_signal_adds_files(self, make_window, tmp_path, qapp):
        window = make_window()
        pdf = _make_pdf(tmp_path / "drop.pdf")
        window.file_list.files_dropped.emit([str(pdf)])
        qapp.processEvents()
        assert window.file_list.get_files() == [pdf]

    def test_recent_menu_reflects_store(self, make_window, gui_env, tmp_path):
        settings, store, qapp = gui_env
        settings.recent_files_enabled = True
        pdf = _make_pdf(tmp_path / "recent.pdf")
        store.add_file(pdf)
        window = make_window()
        window._refresh_recent_menu()
        labels = [action.text() for action in window.recent_menu.actions()]
        assert any("recent.pdf" in label for label in labels)
        window._clear_recent_files()
        assert store.get_recent() == []
        assert window.toast.message_label.text() == "Recent files cleared"
        assert window.toast.property("tone") == "info"

    def test_idle_job_panel_hint_updates_for_files_certificate_and_dry_run(
        self, make_window, tmp_path
    ):
        window = make_window()
        assert window.job_panel.status == "idle"
        assert window.job_panel.message_label.text() == "Add PDF files to get started."

        pdf = _make_pdf(tmp_path / "summary.pdf")
        window.add_files([str(pdf)])
        summary = window.job_panel.message_label.text()
        assert summary.startswith("Simulation mode · 1 file(s) ready.")
        assert "Expected PAdES level:" in summary
        assert "pre-signing expectation; verify after signing" in summary
        assert "achieved" not in summary.lower()

        updated = Settings(
            nss_db_path=window.settings.nss_db_path,
            dry_run=False,
            recent_files_enabled=False,
            pin_cache_enabled=False,
            system_notifications_enabled=False,
            log_level="WARNING",
            theme="light",
            signature_template="default",
        )
        window._on_settings_saved(updated)
        summary = window.job_panel.message_label.text()
        assert summary.startswith("Ready to sign 1 file(s) with Test Signer.")
        assert "Expected PAdES level:" in summary
        assert "verify after signing" in summary
        assert "Caveats:" in window.job_panel.message_label.toolTip()
        assert "achieved" not in summary.lower()

        window.cert_selector.set_empty_state("No certificate loaded")
        summary = window.job_panel.message_label.text()
        assert summary.startswith("1 file(s) ready · load a certificate to sign.")
        assert "Expected PAdES level:" in summary
        assert "Caveats:" in window.job_panel.message_label.toolTip()

        window.clear_files()
        assert window.job_panel.message_label.text() == "Add PDF files to get started."

    def test_dismissing_job_result_restores_idle_hint(self, make_window, tmp_path):
        window = make_window()
        pdf = _make_pdf(tmp_path / "dismiss.pdf")
        window.add_files([str(pdf)])
        window.job_panel.finish("success", "Signed 1 file(s) successfully", folder=tmp_path)
        assert window.job_panel.status == "done"
        window.job_panel.dismiss_button.click()
        assert window.job_panel.status == "idle"
        summary = window.job_panel.message_label.text()
        assert summary.startswith("Simulation mode · 1 file(s) ready.")
        assert "Expected PAdES level:" in summary
        assert "verify after signing" in summary

    def test_toast_confirms_file_add_and_clear(self, make_window, tmp_path):
        window = make_window()
        pdf = _make_pdf(tmp_path / "toast.pdf")
        window.add_files([str(pdf)])
        assert window.toast.isHidden() is False
        assert window.toast.message_label.text() == "1 file(s) added"
        assert window.toast.property("tone") == "success"

        window.clear_files()
        assert window.toast.message_label.text() == "File list cleared"
        assert window.toast.property("tone") == "info"

    def test_only_integrated_add_button_opens_file_chooser(self, make_window, monkeypatch):
        window = make_window()
        calls = []
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QFileDialog.getOpenFileNames",
            lambda *args, **kwargs: calls.append(True) or ([], ""),
        )
        assert window.add_button.text() == "Add PDFs…"
        window.add_button.click()
        assert calls == [True]
        assert window.file_list.empty_state.findChildren(QPushButton) == []
        assert not hasattr(window.file_list.empty_state, "add_button")
        assert not hasattr(window.file_list, "add_requested")
        window.open_action.trigger()
        assert calls == [True, True]


class TestMainWindowCertificates:
    def test_dry_run_certificates_loaded_in_background(self, make_window):
        window = make_window()
        assert not window._cert_loading
        assert window.cert_selector.combo.count() == 2
        selected = window.cert_selector.selected_certificate()
        assert selected is not None
        assert selected.display_name == "Test Signer"

    def test_certificate_failure_surfaces_error_state(self, make_window, monkeypatch):
        window = make_window()
        errors = []
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QMessageBox.critical",
            lambda parent, title, message: errors.append((title, message)),
        )
        window._cert_load_silent = False
        window._pending_sign = (MagicMock(), "2468")
        window._session_pin = "2468"
        window._on_certificates_failed("USB token not detected. Check the connection.")
        assert window.cert_selector.combo.count() == 0
        assert "USB token not detected" in window.cert_selector.details_label.text()
        assert errors and errors[0][0] == "Token error"
        assert not window._cert_loading
        assert window._pending_sign is None
        assert window._session_pin is None


class TestConflictDialog:
    def test_defaults_batch_note_and_accessible_controls(self, qapp, tmp_path):
        paths = [tmp_path / "a_signed.pdf", tmp_path / "b_signed.pdf"]
        dialog = ConflictDialog(paths=paths)
        try:
            assert dialog.choice is ConflictChoice.SAVE_COPY
            assert dialog.save_copy_button.isDefault() is True
            assert not hasattr(dialog, "apply_to_all_check")
            assert dialog.apply_to_all_label.isHidden() is False
            assert dialog.apply_to_all_label.text() == (
                "This choice applies to all conflicting files in this batch."
            )
            assert dialog.apply_to_all is True
            assert dialog.path_list.count() == 2
            assert dialog.path_list.item(0).text() == str(paths[0])
            assert dialog.path_list.item(1).text() == str(paths[1])
            assert dialog.path_list.item(0).toolTip() == str(paths[0])
            for button in (
                dialog.save_copy_button,
                dialog.replace_button,
                dialog.cancel_button,
            ):
                assert button.accessibleName()
                assert button.accessibleDescription()
            assert dialog.accessibleName()
            assert dialog.accessibleDescription()

            dialog.replace_button.click()
            assert dialog.choice is ConflictChoice.REPLACE
            assert dialog.apply_to_all is True
            assert dialog.result() == QDialog.DialogCode.Accepted
        finally:
            dialog.deleteLater()

    def test_single_conflict_hides_batch_note_and_cancel_rejects(self, qapp, tmp_path):
        dialog = ConflictDialog(paths=[tmp_path / "only_signed.pdf"])
        try:
            assert dialog.apply_to_all_label.isHidden() is True
            assert dialog.apply_to_all is True
            dialog.cancel_button.click()
            assert dialog.choice is ConflictChoice.CANCEL
            assert dialog.apply_to_all is False
            assert dialog.result() == QDialog.DialogCode.Rejected
        finally:
            dialog.deleteLater()

    def test_ask_maps_accepted_replace_and_rejected_cancel(self, qapp, monkeypatch, tmp_path):
        paths = [tmp_path / "a_signed.pdf", tmp_path / "b_signed.pdf"]

        def accept_replace(self):
            self._choose(ConflictChoice.REPLACE)
            return QDialog.DialogCode.Accepted

        monkeypatch.setattr(ConflictDialog, "exec", accept_replace)
        assert ConflictDialog.ask(None, paths) == (ConflictChoice.REPLACE, True)

        def accept_save_copy(self):
            self._choose(ConflictChoice.SAVE_COPY)
            return QDialog.DialogCode.Accepted

        monkeypatch.setattr(ConflictDialog, "exec", accept_save_copy)
        assert ConflictDialog.ask(None, paths) == (ConflictChoice.SAVE_COPY, True)

        def reject_dialog(self):
            self.reject()
            return QDialog.DialogCode.Rejected

        monkeypatch.setattr(ConflictDialog, "exec", reject_dialog)
        assert ConflictDialog.ask(None, paths) == (ConflictChoice.CANCEL, False)


class TestMainWindowSigning:
    def test_dry_run_signing_end_to_end(self, make_window, gui_env, tmp_path, monkeypatch):
        settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "contract.pdf")
        window.add_files([str(pdf)])
        assert window.cert_selector.selected_certificate() is not None

        class FastMockBatchManager:
            def __init__(self, *args, **kwargs):
                from pdfsigner.core.mock import MockBatchManager

                self._inner = MockBatchManager(*args, **kwargs)

            def sign_batch(self, **kwargs):
                kwargs_with_delay = dict(kwargs)
                self._inner.delay = 0.0
                return self._inner.sign_batch(**kwargs_with_delay)

        monkeypatch.setattr("pdfsigner.gui.services.MockBatchManager", FastMockBatchManager)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")

        appearance = SignatureAppearance(
            visible=True,
            page="last",
            position_preference=PositionPreference.BOTTOM_RIGHT,
        )
        result = SignatureOptionsResult(
            appearance=appearance,
            template="default",
            metadata={"reason": "Approval", "location": "", "contact_info": ""},
        )

        class FakeOptionsDialog:
            def __init__(self, *args, **kwargs):
                pass

            def exec(self):
                return QDialog.DialogCode.Accepted

            def get_result(self):
                return result

        monkeypatch.setattr("pdfsigner.gui.main_window.SignatureOptionsDialog", FakeOptionsDialog)
        opened_urls: list[QUrl] = []
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QDesktopServices.openUrl",
            lambda url: opened_urls.append(url) or True,
        )
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )
        output = tmp_path / "contract_signed.pdf"
        assert output.exists()
        assert window.file_list.get_status(pdf) == "signed"
        assert window.file_list.get_message(pdf) == "Signed → contract_signed.pdf"
        assert (tmp_path / "contract_signed.pdf") in window.file_list.get_files()
        assert window.file_list.get_status(tmp_path / "contract_signed.pdf") == "warning"
        assert window.findChild(ProgressDialog) is None
        assert not hasattr(window, "_progress_dialog")
        assert window.job_panel.status == "warning"
        assert window.job_panel.busy is False
        assert window.job_panel.message_label.text() == "Signed 1 file(s); verification skipped"
        assert window.toast.property("tone") == "warning"
        assert "Verification skipped: dry-run mode" in window.job_panel.warnings_label.text()
        assert not window.job_panel.open_folder_button.isHidden()
        assert window.job_panel.cancel_button.isHidden()
        assert window.job_panel.progress_bar.isHidden()
        window.job_panel.open_folder_button.click()
        assert opened_urls == [QUrl.fromLocalFile(str(tmp_path))]

    def test_dry_run_encrypted_pdf_does_not_prompt_and_warns(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_encrypted_pdf(tmp_path / "encrypted_dry_run.pdf")
        original = pdf.read_bytes()
        window.add_files([str(pdf)])

        def fail_password_prompt(*args, **kwargs):
            raise AssertionError("dry-run must not prompt for PDF passwords")

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fail_password_prompt))

        class FastMockBatchManager:
            def __init__(self, *args, **kwargs):
                from pdfsigner.core.mock import MockBatchManager

                self._inner = MockBatchManager(*args, **kwargs)

            def sign_batch(self, **kwargs):
                self._inner.delay = 0.0
                return self._inner.sign_batch(**kwargs)

        monkeypatch.setattr("pdfsigner.gui.services.MockBatchManager", FastMockBatchManager)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        self._patch_options(monkeypatch)

        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: window.file_list.get_status(pdf) == "signed"
            and not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )
        output = tmp_path / "encrypted_dry_run_signed.pdf"
        assert output.exists()
        assert output.read_bytes() == original
        assert not window.job_panel.warnings_label.isHidden()
        assert "Dry-run: encrypted PDF simulated without password" in (
            window.job_panel.warnings_label.text()
        )
        assert window._pdf_passwords == {}

    def test_encrypted_preflight_prompts_before_options_and_clears_secret(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        _settings.dry_run = False
        pdf = _make_encrypted_pdf(tmp_path / "encrypted.pdf")
        window.add_files([str(pdf)])
        calls: list[str] = []
        captured: dict[str, object] = {}

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            calls.append(title)
            return "pdf-secret"

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        options = self._patch_options(monkeypatch)

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            import copy

            from pdfsigner.gui.models import SignFileResult, SignOutcome

            snapshot = copy.copy(request)
            snapshot.pdf_passwords = dict(request.pdf_passwords)
            captured["request"] = snapshot
            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=tmp_path / "encrypted_signed.pdf",
                    )
                ],
                dry_run=True,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: "request" in captured
            and not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )

        assert calls == ["PDF Password Required"]
        request = captured["request"]
        assert request.pdf_passwords == {pdf.resolve(): "pdf-secret"}
        assert "pdf-secret" not in repr(request)
        assert options.template == request.template
        assert window._pdf_passwords == {}
        assert window.file_list.get_status(pdf) == "signed"

    def test_conflict_save_copy_names_numbered_output(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "contract.pdf")
        existing = tmp_path / "contract_signed.pdf"
        existing.write_bytes(b"previous signed output")
        window.add_files([str(pdf)])

        asked: list[list[Path]] = []

        def fake_ask(parent, paths):
            asked.append(list(paths))
            return ConflictChoice.SAVE_COPY, True

        monkeypatch.setattr("pdfsigner.gui.main_window.ConflictDialog.ask", fake_ask)
        captured: dict[str, object] = {}

        class CapturingFastMockBatchManager:
            def __init__(self, *args, **kwargs):
                from pdfsigner.core.mock import MockBatchManager

                self._inner = MockBatchManager(*args, **kwargs)

            def sign_batch(self, **kwargs):
                captured["overwrite"] = kwargs.get("overwrite")
                self._inner.delay = 0.0
                return self._inner.sign_batch(**kwargs)

        monkeypatch.setattr(
            "pdfsigner.gui.services.MockBatchManager", CapturingFastMockBatchManager
        )
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        self._patch_options(monkeypatch)

        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )

        assert asked == [[existing]]
        assert captured["overwrite"] is False
        output = tmp_path / "contract_signed (2).pdf"
        assert output.exists()
        assert existing.read_bytes() == b"previous signed output"
        assert window.file_list.get_status(pdf) == "signed"
        assert window.file_list.get_message(pdf) == "Signed → contract_signed (2).pdf"

    def test_conflict_replace_uses_overwrite_true(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "replace.pdf")
        existing = tmp_path / "replace_signed.pdf"
        existing.write_bytes(b"old bytes")
        window.add_files([str(pdf)])

        asked: list[list[Path]] = []

        def fake_ask(parent, paths):
            asked.append(list(paths))
            return ConflictChoice.REPLACE, True

        monkeypatch.setattr("pdfsigner.gui.main_window.ConflictDialog.ask", fake_ask)
        captured: dict[str, object] = {}

        class CapturingFastMockBatchManager:
            def __init__(self, *args, **kwargs):
                from pdfsigner.core.mock import MockBatchManager

                self._inner = MockBatchManager(*args, **kwargs)

            def sign_batch(self, **kwargs):
                captured["overwrite"] = kwargs.get("overwrite")
                self._inner.delay = 0.0
                return self._inner.sign_batch(**kwargs)

        monkeypatch.setattr(
            "pdfsigner.gui.services.MockBatchManager", CapturingFastMockBatchManager
        )
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        self._patch_options(monkeypatch)

        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )

        assert asked == [[existing]]
        assert captured["overwrite"] is True
        assert existing.read_bytes() != b"old bytes"
        assert not (tmp_path / "replace_signed (2).pdf").exists()
        assert window.file_list.get_status(pdf) == "signed"

    def test_conflict_cancel_aborts_without_starting_worker(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "cancel-conflict.pdf")
        existing = tmp_path / "cancel-conflict_signed.pdf"
        existing.write_bytes(b"keep me")
        window.add_files([str(pdf)])

        asked: list[list[Path]] = []

        def fake_ask(parent, paths):
            asked.append(list(paths))
            return ConflictChoice.CANCEL, False

        monkeypatch.setattr("pdfsigner.gui.main_window.ConflictDialog.ask", fake_ask)
        sign_calls: list[object] = []
        monkeypatch.setattr(
            "pdfsigner.gui.workers.sign_files",
            lambda *args, **kwargs: sign_calls.append(args),
        )
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        self._patch_options(monkeypatch)
        window._session_pin = "2468"
        window._pending_sign = (MagicMock(), None)

        window.sign_files()
        assert _wait_until(qapp, lambda: bool(asked))

        assert asked == [[existing]]
        assert sign_calls == []
        assert window._signing_active is False
        assert window._sign_worker is None
        assert window._sign_pin is None
        assert window._session_pin is None
        assert window._pending_sign is None
        assert window.job_panel.status == "idle"
        assert existing.read_bytes() == b"keep me"
        assert "Signing cancelled" in window.statusBar().currentMessage()

    def test_conflict_apply_all_handles_batch_with_save_copy(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        pdf_a = _make_pdf(tmp_path / "first.pdf")
        pdf_b = _make_pdf(tmp_path / "second.pdf")
        existing_a = tmp_path / "first_signed.pdf"
        existing_b = tmp_path / "second_signed.pdf"
        existing_a.write_bytes(b"old a")
        existing_b.write_bytes(b"old b")
        window.add_files([str(pdf_a), str(pdf_b)])

        asked: list[list[Path]] = []

        def fake_ask(parent, paths):
            asked.append(list(paths))
            return ConflictChoice.SAVE_COPY, True

        monkeypatch.setattr("pdfsigner.gui.main_window.ConflictDialog.ask", fake_ask)

        class FastMockBatchManager:
            def __init__(self, *args, **kwargs):
                from pdfsigner.core.mock import MockBatchManager

                self._inner = MockBatchManager(*args, **kwargs)

            def sign_batch(self, **kwargs):
                self._inner.delay = 0.0
                return self._inner.sign_batch(**kwargs)

        monkeypatch.setattr("pdfsigner.gui.services.MockBatchManager", FastMockBatchManager)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        self._patch_options(monkeypatch)

        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=10.0,
        )

        assert len(asked) == 1
        assert set(asked[0]) == {existing_a, existing_b}
        assert (tmp_path / "first_signed (2).pdf").exists()
        assert (tmp_path / "second_signed (2).pdf").exists()
        assert existing_a.read_bytes() == b"old a"
        assert existing_b.read_bytes() == b"old b"

    def test_output_overwrite_setting_skips_conflict_dialog(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        window.settings = window.settings.model_copy(update={"output_overwrite": True})
        pdf = _make_pdf(tmp_path / "pref.pdf")
        existing = tmp_path / "pref_signed.pdf"
        existing.write_bytes(b"old pref")
        window.add_files([str(pdf)])

        def fail_ask(parent, paths):
            raise AssertionError("conflict dialog should not be shown")

        monkeypatch.setattr("pdfsigner.gui.main_window.ConflictDialog.ask", fail_ask)
        captured: dict[str, object] = {}

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            from pdfsigner.gui.models import SignFileResult, SignOutcome

            captured["overwrite"] = request.overwrite
            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=existing,
                    )
                ],
                dry_run=True,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        self._patch_options(monkeypatch)

        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=6.0,
        )
        assert captured["overwrite"] is True

    def test_signing_warnings_are_displayed_in_job_panel(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "warnings.pdf")
        window.add_files([str(pdf)])
        output = tmp_path / "warnings_signed.pdf"

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            from pdfsigner.gui.models import SignFileResult, SignOutcome

            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=output,
                        warnings=[
                            "LTV skipped for encrypted PDF",
                            "Archive timestamp skipped",
                        ],
                        verified=True,
                        trusted=True,
                        pades_level="B-B",
                    )
                ],
                dry_run=True,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        self._patch_options(monkeypatch)

        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=6.0,
        )
        assert window.job_panel.status == "done"
        assert window.job_panel.warnings_label.isHidden() is False
        warning_text = window.job_panel.warnings_label.text()
        assert "LTV skipped for encrypted PDF" in warning_text
        assert "(+1 more)" in warning_text
        assert "Archive timestamp skipped" in window.job_panel.warnings_label.toolTip()
        assert "LTV skipped for encrypted PDF" in window.job_panel.accessibleDescription()

    def test_signing_failure_shows_error_and_marks_rows(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "failure.pdf")
        window.add_files([str(pdf)])
        errors = []
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QMessageBox.critical",
            lambda parent, title, message: errors.append((title, message)),
        )
        monkeypatch.setattr(
            "pdfsigner.gui.workers.sign_files",
            lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("Incorrect PIN")),
        )
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "0000")

        appearance = SignatureAppearance(visible=False)
        result = SignatureOptionsResult(
            appearance=appearance,
            template="",
            metadata={"reason": "", "location": "", "contact_info": ""},
        )

        class FakeOptionsDialog:
            def __init__(self, *args, **kwargs):
                pass

            def exec(self):
                return QDialog.DialogCode.Accepted

            def get_result(self):
                return result

        monkeypatch.setattr("pdfsigner.gui.main_window.SignatureOptionsDialog", FakeOptionsDialog)
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=5.0,
        )
        assert window.file_list.get_status(pdf) == "error"
        assert errors
        assert errors[0][0] == "Token error"
        assert "Incorrect PIN" in errors[0][1]
        assert window.findChild(ProgressDialog) is None
        assert window.job_panel.busy is False
        assert window.job_panel.status == "failed"
        assert window.job_panel.property("status") == "error"
        assert "Incorrect PIN" in window.job_panel.message_label.text()
        assert window.job_panel.open_folder_button.isHidden()
        assert not window.job_panel.dismiss_button.isHidden()

    def test_cancel_sets_worker_cancel_event(self, make_window):
        window = make_window()
        window.job_panel.start("Signing 1 file(s)", 1)
        window._session_pin = "1234"
        fake_worker = MagicMock()
        window._sign_worker = fake_worker
        window._on_cancel_signing()
        fake_worker.cancel.assert_called_once()
        assert window._session_pin is None
        assert "Cancelling" in window.job_panel.message_label.text()
        assert not window.job_panel.cancel_button.isEnabled()
        window._sign_worker = None

    def test_cancel_button_click_cancels_active_worker(self, make_window):
        window = make_window()
        window.job_panel.start("Signing 1 file(s)", 1)
        fake_worker = MagicMock()
        window._sign_worker = fake_worker
        window.job_panel.cancel_button.click()
        fake_worker.cancel.assert_called_once()
        window._sign_worker = None

    def test_signing_with_empty_list_is_noop(self, make_window):
        window = make_window()
        window.sign_files()
        assert "No PDF" in window.statusBar().currentMessage()

    def test_signing_uses_inline_job_panel_instead_of_modal_progress(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "inline.pdf")
        window.add_files([str(pdf)])
        started = threading.Event()
        release = threading.Event()

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            from pdfsigner.gui.models import ProgressInfo, SignFileResult, SignOutcome

            if progress_callback is not None:
                progress_callback(
                    ProgressInfo(
                        total=1,
                        completed=0,
                        failed=0,
                        current_file=pdf.name,
                        current_path=pdf,
                        percentage=50.0,
                        status="processing",
                    )
                )
            started.set()
            release.wait(3.0)
            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=tmp_path / "inline_signed.pdf",
                        verified=True,
                        trusted=True,
                        pades_level="B-B",
                    )
                ],
                dry_run=True,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        self._patch_options(monkeypatch)

        window.sign_files()
        assert _wait_until(qapp, lambda: started.is_set() and window.job_panel.busy)
        qapp.processEvents()
        assert window.findChild(ProgressDialog) is None
        assert window.job_panel.status == "busy"
        assert "Signing" in window.job_panel.title_label.text()
        assert not window.job_panel.progress_bar.isHidden()
        assert window.job_panel.progress_bar.value() == 50
        assert not window.job_panel.cancel_button.isHidden()
        assert window.job_panel.open_folder_button.isHidden()
        release.set()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=6.0,
        )
        assert window.job_panel.busy is False
        assert window.job_panel.status == "done"

    @staticmethod
    def _patch_options(monkeypatch):
        appearance = SignatureAppearance(visible=False)
        result = SignatureOptionsResult(
            appearance=appearance,
            template="",
            metadata={"reason": "", "location": "", "contact_info": ""},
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

    def test_reuses_session_pin_in_memory(self, make_window, monkeypatch):
        window = make_window()
        spy = MagicMock(return_value="9999")
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", spy)
        window._session_pin = "2468"
        assert window._request_signing_pin() == "2468"
        spy.assert_not_called()
        assert window._session_pin == "2468"

    def test_sign_files_ignored_while_certificates_loading(self, make_window):
        window = make_window()
        pending = (MagicMock(), "2468")
        window._cert_loading = True
        window._pending_sign = pending
        window._session_pin = "2468"
        try:
            window.sign_files()
            assert "still loading" in window.statusBar().currentMessage().lower()
            assert window._pending_sign is pending
            assert window._session_pin == "2468"
        finally:
            window._cert_loading = False
            window._pending_sign = None
            window._session_pin = None

    def test_clear_files_aborts_pending_sign_and_clears_session_pin(
        self, make_window, monkeypatch, tmp_path, qapp
    ):
        window = make_window()
        pdf = _make_pdf(tmp_path / "pending.pdf")
        window.add_files([str(pdf)])
        window.cert_selector.set_certificates([])
        window.settings.dry_run = False
        spy_pin = MagicMock(return_value="2468")
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", spy_pin)
        window._start_certificate_load = MagicMock()  # type: ignore[method-assign]
        self._patch_options(monkeypatch)
        sign_spy = MagicMock()
        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", sign_spy)
        window.sign_files()
        assert _wait_until(qapp, lambda: window._pending_sign is not None)
        assert window._pending_sign is not None
        assert window._session_pin == "2468"
        assert window._start_certificate_load.call_count == 1

        window.clear_files()
        assert window._pending_sign is None
        assert window._session_pin is None

        window._on_certificates_loaded(_fake_certificates())
        assert not window._signing_active
        sign_spy.assert_not_called()
        window._start_certificate_load.assert_called_once()

    def test_start_signing_with_empty_list_clears_pending_state(self, make_window):
        window = make_window()
        options = SignatureOptionsResult(
            appearance=SignatureAppearance(visible=False),
            template="",
            metadata={"reason": "", "location": "", "contact_info": ""},
        )
        cert = _fake_certificates()[0]
        window._pending_sign = (options, "2468")
        window._session_pin = "2468"
        window._start_signing(options, cert, "2468")
        assert window._pending_sign is None
        assert window._session_pin is None

    def test_session_pin_moves_to_active_signing_and_is_cleared(
        self, make_window, tmp_path, monkeypatch, qapp
    ):
        window = make_window()
        pdf = _make_pdf(tmp_path / "active-pin.pdf")
        window.add_files([str(pdf)])
        self._patch_options(monkeypatch)
        started = threading.Event()
        release = threading.Event()

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            from pdfsigner.gui.models import SignFileResult, SignOutcome

            started.set()
            release.wait(3.0)
            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=tmp_path / "active-pin_signed.pdf",
                    )
                ],
                dry_run=True,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        spy_pin = MagicMock(return_value="9999")
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", spy_pin)
        window._session_pin = "1234"
        window.sign_files()
        try:
            assert _wait_until(qapp, lambda: started.is_set() and window._signing_active)
            assert window._sign_pin == "1234"
            assert window._session_pin is None
            assert not window.job_panel.cancel_button.isHidden()
            spy_pin.assert_not_called()
        finally:
            release.set()
        assert _wait_until(
            qapp,
            lambda: not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=6.0,
        )

    def test_cache_takes_precedence_over_session_pin(self, make_window, monkeypatch):
        window = make_window()
        window.settings.pin_cache_enabled = True
        clear_global_cache()
        get_pin_cache(300).store("1111")
        window._session_pin = "2468"
        spy = MagicMock(return_value="9999")
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", spy)
        try:
            assert window._request_signing_pin() == "1111"
            spy.assert_not_called()
        finally:
            clear_global_cache()

    def test_session_pin_cleared_on_close(self, make_window):
        window = make_window()
        window._session_pin = "2468"
        window.close()
        assert window._session_pin is None

    def test_close_event_no_preserves_session_pin_and_pending(self, make_window, monkeypatch):
        window = make_window()
        pending = (MagicMock(), "2468")
        window._session_pin = "2468"
        window._pending_sign = pending
        window._signing_active = True
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QMessageBox.question",
            lambda *args, **kwargs: QMessageBox.StandardButton.No,
        )
        event = QCloseEvent()
        try:
            window.closeEvent(event)
            assert not event.isAccepted()
            assert window._session_pin == "2468"
            assert window._pending_sign is pending
        finally:
            window._signing_active = False
            window._session_pin = None
            window._pending_sign = None

    def test_close_event_yes_clears_session_pin_and_pending(self, make_window, monkeypatch):
        window = make_window()
        window._session_pin = "2468"
        window._pending_sign = (MagicMock(), "2468")
        window._signing_active = True
        worker = MagicMock()
        window._sign_worker = worker
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QMessageBox.question",
            lambda *args, **kwargs: QMessageBox.StandardButton.Yes,
        )
        event = QCloseEvent()
        try:
            window.closeEvent(event)
            assert event.isAccepted()
            worker.cancel.assert_called_once()
            assert window._session_pin is None
            assert window._pending_sign is None
        finally:
            window._signing_active = False
            window._sign_worker = None

    def test_close_event_clean_close_clears_pending_and_session_pin(self, make_window):
        window = make_window()
        window._session_pin = "2468"
        window._pending_sign = (MagicMock(), "2468")
        event = QCloseEvent()
        window.closeEvent(event)
        assert event.isAccepted()
        assert window._session_pin is None
        assert window._pending_sign is None

    def test_session_pin_cleared_on_failure(self, make_window, monkeypatch):
        window = make_window()
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QMessageBox.critical",
            lambda *args, **kwargs: QMessageBox.StandardButton.Ok,
        )
        window._session_pin = "2468"
        window._pending_sign = (MagicMock(), None)
        window._on_sign_failed("Token error")
        assert window._session_pin is None
        assert window._pending_sign is None
        assert window.job_panel.status == "failed"
        assert window.job_panel.busy is False

    def test_open_folder_slot_uses_desktop_services(self, make_window, tmp_path, monkeypatch):
        window = make_window()
        opened: list[QUrl] = []
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QDesktopServices.openUrl",
            lambda url: opened.append(url) or True,
        )
        window._open_folder(tmp_path)
        assert opened == [QUrl.fromLocalFile(str(tmp_path))]

        window.job_panel.finish("success", "Signed", folder=tmp_path)
        window.job_panel.open_folder_button.click()
        assert len(opened) == 2
        assert opened[-1] == QUrl.fromLocalFile(str(tmp_path))

    def test_pending_sign_uses_selected_certificate_without_input_dialog(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        from pdfsigner.gui import main_window as main_window_module

        _settings, _store, qapp = gui_env
        window = make_window()
        certs = _fake_certificates()
        assert window.cert_selector.select_by_id(b"SECOND-ID") is True
        assert window._select_pending_certificate(certs).pkcs11_id == b"SECOND-ID"
        assert not hasattr(main_window_module, "QInputDialog")

        pdf = _make_pdf(tmp_path / "selected-cert.pdf")
        window.add_files([str(pdf)])
        captured: dict[str, object] = {}

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            from pdfsigner.gui.models import SignFileResult, SignOutcome

            captured["request"] = request
            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=tmp_path / "selected-cert_signed.pdf",
                    )
                ],
                dry_run=True,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        spy = MagicMock(return_value="1234")
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", spy)
        self._patch_options(monkeypatch)
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: "request" in captured
            and not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=6.0,
        )
        request = captured["request"]
        assert getattr(request, "cert_id") == b"SECOND-ID"
        assert spy.call_count == 1

    def test_single_pin_flow_loads_certs_and_signs_with_one_prompt(
        self, gui_env, tmp_path, monkeypatch, qapp
    ):
        settings, _store, qapp = gui_env
        non_dry = Settings(
            nss_db_path=settings.nss_db_path,
            dry_run=False,
            recent_files_enabled=False,
            pin_cache_enabled=False,
            system_notifications_enabled=False,
            log_level="WARNING",
            theme="light",
            signature_template="default",
        )
        monkeypatch.setattr("pdfsigner.config.settings._settings", non_dry)
        certs = _fake_certificates()
        loader_calls: list[dict[str, object]] = []

        def fake_loader(**kwargs):
            loader_calls.append(kwargs)
            return list(certs)

        monkeypatch.setattr("pdfsigner.gui.workers.load_certificates", fake_loader)
        clear_global_cache()
        from pdfsigner.gui.main_window import MainWindow

        window = MainWindow()
        try:
            pdf = _make_pdf(tmp_path / "single-pin.pdf")
            window.add_files([str(pdf)])
            assert window.cert_selector.selected_certificate() is None

            prompts: list[str | None] = []

            def fake_ask_pin(parent, message=None, **kwargs):
                prompts.append(message)
                return "2468"

            monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", fake_ask_pin)
            captured: dict[str, object] = {}

            def fake_sign(request, *, progress_callback=None, cancel_event=None):
                from pdfsigner.gui.models import SignFileResult, SignOutcome

                captured["request"] = request
                captured["pin"] = request.pin
                captured["cert_id"] = request.cert_id
                return SignOutcome(
                    total=1,
                    successful=1,
                    failed=0,
                    results=[
                        SignFileResult(
                            success=True,
                            input_path=pdf,
                            output_path=tmp_path / "single-pin_signed.pdf",
                            verified=True,
                            trusted=True,
                            pades_level="B-B",
                        )
                    ],
                    dry_run=False,
                )

            monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
            self._patch_options(monkeypatch)
            window.sign_files()
            assert _wait_until(
                qapp,
                lambda: "request" in captured
                and not window._signing_active
                and not window._cert_loading
                and not window._preflight_active
                and not any(t.isRunning() for t in list(window._threads)),
                timeout=8.0,
            )
            assert len(prompts) == 1
            assert len(loader_calls) == 1
            assert loader_calls[0]["pin"] == "2468"
            assert captured["pin"] == "2468"
            assert captured["cert_id"] == certs[0].pkcs11_id
            assert window._session_pin is None
            assert window._pending_sign is None
            assert get_pin_cache(300).get() is None
            assert window.job_panel.status == "done"
            assert window.findChild(ProgressDialog) is None
        finally:
            clear_global_cache()
            window.close()
            window.deleteLater()
            qapp.processEvents()


class TestMainWindowValidation:
    def test_validation_hides_cancel_and_ignores_cancel_request(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "blocked-validation.pdf")
        window.add_files([str(pdf)])
        assert _wait_until(qapp, lambda: not window._scan_running)
        started = threading.Event()
        release = threading.Event()

        def fake_validate(files, *, passwords=None, result_callback):
            from pdfsigner.core.validator.pdf_validator import (
                ValidationResult,
            )

            started.set()
            release.wait(3.0)
            results = [
                ValidationResult(
                    file_path=path,
                    is_signed=False,
                    signature_count=0,
                    all_valid=True,
                    signatures=[],
                )
                for path in files
            ]
            for result in results:
                result_callback(result)
            return results

        monkeypatch.setattr("pdfsigner.gui.workers.validate_files", fake_validate)
        window.validate_files()
        try:
            assert _wait_until(qapp, lambda: started.is_set())
            assert window.job_panel.status == "busy"
            assert window.job_panel.cancel_button.isHidden()
            emitted: list[bool] = []
            window.job_panel.cancel_requested.connect(lambda: emitted.append(True))
            window.job_panel._on_cancel_clicked()
            assert emitted == []
            assert window.job_panel.cancel_button.isEnabled()
        finally:
            release.set()
        assert _wait_until(
            qapp,
            lambda: not window._validation_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=6.0,
        )

    def test_validation_finished_all_errors_sets_error_state(self, make_window, tmp_path):
        window = make_window()
        pdf = _make_pdf(tmp_path / "broken.pdf")
        result = ValidationResult(
            file_path=pdf,
            is_signed=False,
            signature_count=0,
            all_valid=False,
            signatures=[],
            error="boom",
        )
        window._validation_active = True
        window._on_validation_finished([result])
        message = "Validation failed: could not read 1 file(s)"
        assert not window._validation_active
        assert window.job_panel.status == "failed"
        assert window.job_panel.property("status") == "error"
        assert window.job_panel.message_label.text() == message
        assert window.status_label.text() == message
        assert window.statusBar().currentMessage() == message
        assert window.toast.message_label.text() == message
        assert window.toast.property("tone") == "error"

    def test_validation_finished_mixed_error_and_signature_warns(self, make_window, tmp_path):
        window = make_window()
        broken = _make_pdf(tmp_path / "broken.pdf")
        signed = _make_pdf(tmp_path / "signed.pdf")
        results = [
            ValidationResult(
                file_path=broken,
                is_signed=False,
                signature_count=0,
                all_valid=False,
                signatures=[],
                error="boom",
            ),
            ValidationResult(
                file_path=signed,
                is_signed=True,
                signature_count=1,
                all_valid=True,
                signatures=[],
            ),
        ]
        window._on_validation_finished(results)
        message = "Validation complete: 1 error(s), 1 signature(s)"
        assert window.job_panel.status == "warning"
        assert window.job_panel.property("status") == "warning"
        assert window.job_panel.message_label.text() == message
        assert window.status_label.text() == message
        assert window.statusBar().currentMessage() == message
        assert window.toast.message_label.text() == message
        assert window.toast.property("tone") == "warning"

    def test_validation_finished_error_without_signatures_warns(self, make_window, tmp_path):
        window = make_window()
        broken = _make_pdf(tmp_path / "broken.pdf")
        plain = _make_pdf(tmp_path / "plain.pdf")
        results = [
            ValidationResult(
                file_path=broken,
                is_signed=False,
                signature_count=0,
                all_valid=False,
                signatures=[],
                error="boom",
            ),
            ValidationResult(
                file_path=plain,
                is_signed=False,
                signature_count=0,
                all_valid=True,
                signatures=[],
            ),
        ]
        window._on_validation_finished(results)
        message = "Validation complete: 1 error(s), no signatures found"
        assert window.job_panel.status == "warning"
        assert window.job_panel.property("status") == "warning"
        assert window.job_panel.message_label.text() == message
        assert window.toast.property("tone") == "warning"

    def test_validation_finished_ignores_unsigned_all_valid_for_success(
        self, make_window, tmp_path
    ):
        window = make_window()
        plain = _make_pdf(tmp_path / "plain.pdf")
        signed = _make_pdf(tmp_path / "signed.pdf")
        results = [
            ValidationResult(
                file_path=plain,
                is_signed=False,
                signature_count=0,
                all_valid=False,
                signatures=[],
            ),
            ValidationResult(
                file_path=signed,
                is_signed=True,
                signature_count=2,
                all_valid=True,
                signatures=[],
            ),
        ]
        window._on_validation_finished(results)
        message = "Validation complete: 2 valid signature(s)"
        assert window.job_panel.status == "done"
        assert window.job_panel.property("status") == "success"
        assert window.job_panel.message_label.text() == message
        assert window.toast.property("tone") == "success"

    def test_validation_updates_rows_and_status(self, make_window, gui_env, tmp_path):
        settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "unsigned.pdf")
        window.add_files([str(pdf)])
        window.validate_files()
        assert _wait_until(
            qapp,
            lambda: not window._validation_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=6.0,
        )
        assert window.file_list.get_status(pdf) == "pending"
        assert "No signatures" in window.file_list.get_message(pdf)
        assert "no signatures" in window.statusBar().currentMessage().lower()
        assert window.findChild(ProgressDialog) is None
        assert window.job_panel.busy is False
        assert window.job_panel.status == "done"
        assert window.job_panel.property("status") == "info"
        assert "no signatures" in window.job_panel.message_label.text().lower()
        assert window.job_panel.open_folder_button.isHidden()

    def test_cached_validation_opens_details_dialog(self, make_window, tmp_path, monkeypatch):
        window = make_window()
        pdf = _make_pdf(tmp_path / "details.pdf")
        window.add_files([str(pdf)])
        result = ValidationResult(
            file_path=pdf,
            is_signed=False,
            signature_count=0,
            all_valid=True,
            signatures=[],
        )
        window._validation_cache[pdf] = result
        created = []

        class FakeValidationDialog:
            def __init__(self, parent=None, result=None):
                created.append(result)

            def exec(self):
                return QDialog.DialogCode.Accepted

        monkeypatch.setattr("pdfsigner.gui.main_window.ValidationDialog", FakeValidationDialog)
        window._on_file_info_requested(pdf)
        assert created == [result]

    def test_auto_scan_encrypted_shows_warning_without_prompt(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        pdf = _make_encrypted_pdf(tmp_path / "auto-locked.pdf")
        prompts: list[str] = []

        def fail_prompt(parent, *, title, message, placeholder="", error=None):
            prompts.append(title)
            raise AssertionError("auto scan must not prompt for passwords")

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fail_prompt))
        window = make_window()
        window.add_files([str(pdf)])
        assert _wait_until(
            qapp,
            lambda: not window._scan_running and window.file_list.get_status(pdf) == "warning",
            timeout=8.0,
        )

        assert prompts == []
        assert window.file_list.get_status(pdf) == "warning"
        message = window.file_list.get_message(pdf).lower()
        assert "encrypted" in message
        assert "password" in message

    def test_user_validation_prompts_and_caches_password_for_encrypted_pdf(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        pdf = _make_encrypted_pdf(tmp_path / "user-locked.pdf")
        calls: list[tuple[str, str]] = []

        def fake_ask(parent, *, title, message, placeholder="", error=None):
            calls.append((title, message))
            return "pdf-secret"

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask))
        window = make_window()
        window.add_files([str(pdf)])
        assert _wait_until(
            qapp,
            lambda: not window._scan_running and window.file_list.get_status(pdf) == "warning",
            timeout=8.0,
        )
        assert calls == []

        window.validate_files()
        assert _wait_until(
            qapp,
            lambda: not window._validation_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )

        assert len(calls) == 1
        title, message = calls[0]
        assert title == "PDF Password Required"
        assert "validate" in message.lower()
        assert "owner" not in message.lower()
        assert window._pdf_passwords[pdf.resolve()] == "pdf-secret"
        assert window.file_list.get_status(pdf) == "pending"
        assert not window._validation_active
        assert "pdf-secret" not in repr(window._pdf_passwords)

        window.validate_files()
        assert _wait_until(
            qapp,
            lambda: not window._validation_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )
        assert len(calls) == 1
        assert window._pdf_passwords[pdf.resolve()] == "pdf-secret"

        window.clear_files()
        assert window._pdf_passwords == {}

    def test_user_validation_retries_after_incorrect_password(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        pdf = _make_encrypted_pdf(tmp_path / "retry-locked.pdf")
        responses = iter(["wrong-password", "pdf-secret"])
        calls: list[tuple[str, str, str | None]] = []

        def fake_ask(parent, *, title, message, placeholder="", error=None):
            calls.append((title, message, error))
            return next(responses)

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask))
        window = make_window()
        window.add_files([str(pdf)])
        assert _wait_until(
            qapp,
            lambda: not window._scan_running and window.file_list.get_status(pdf) == "warning",
            timeout=8.0,
        )

        window.validate_files()
        assert _wait_until(
            qapp,
            lambda: len(calls) == 2
            and not window._validation_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )

        assert len(calls) == 2
        assert calls[1][2] == "Incorrect password. Try again."
        for title, message, error in calls:
            assert "owner" not in title.lower()
            assert "owner" not in message.lower()
            assert "owner" not in (error or "").lower()
        assert window._pdf_passwords[pdf.resolve()] == "pdf-secret"
        assert window.file_list.get_status(pdf) == "pending"

    def test_file_details_encrypted_prompts_and_shows_result(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        pdf = _make_encrypted_pdf(tmp_path / "details-locked.pdf")
        prompt_calls: list[str] = []

        def fake_ask(parent, *, title, message, placeholder="", error=None):
            prompt_calls.append(message)
            return "pdf-secret"

        created: list[ValidationResult] = []

        class FakeValidationDialog:
            def __init__(self, parent=None, result=None):
                created.append(result)

            def exec(self):
                return QDialog.DialogCode.Accepted

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask))
        monkeypatch.setattr("pdfsigner.gui.main_window.ValidationDialog", FakeValidationDialog)
        window = make_window()
        window.add_files([str(pdf)])
        assert _wait_until(
            qapp,
            lambda: not window._scan_running and window.file_list.get_status(pdf) == "warning",
            timeout=8.0,
        )

        window._on_file_info_requested(pdf)
        assert _wait_until(
            qapp,
            lambda: bool(created) and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )

        assert len(prompt_calls) == 1
        assert "validate" in prompt_calls[0].lower()
        assert "owner" not in prompt_calls[0].lower()
        assert created[0].encrypted is True
        assert created[0].error is None
        assert window._pdf_passwords[pdf.resolve()] == "pdf-secret"


class TestMainWindowSettings:
    def test_settings_saved_updates_dry_run_badge(self, make_window, monkeypatch):
        window = make_window()
        updated = Settings(
            dry_run=False,
            recent_files_enabled=False,
            log_level="WARNING",
            theme="light",
        )
        monkeypatch.setattr("pdfsigner.gui.main_window.get_settings", lambda: updated)
        window._on_settings_saved(updated)
        assert window.dry_run_badge.isHidden()
        assert "Settings saved" in window.statusBar().currentMessage()

    def test_dialog_helpers_can_be_opened(self, make_window, monkeypatch):
        window = make_window()
        opened = []

        class FakeDialog:
            def __init__(self, parent=None):
                self.parent = parent

            def exec(self):
                opened.append(type(self).__name__)
                return QDialog.DialogCode.Accepted

        for name in ("AboutDialog", "HelpDialog", "ShortcutsDialog"):
            fake_cls = type(name, (FakeDialog,), {})
            monkeypatch.setattr(f"pdfsigner.gui.main_window.{name}", fake_cls)
        window.show_about()
        window.show_help()
        window.show_shortcuts()
        assert opened == ["AboutDialog", "HelpDialog", "ShortcutsDialog"]


class TestDragAndDrop:
    def test_drop_event_with_urls_adds_pdf(self, make_window, tmp_path, qapp):
        window = make_window()
        pdf = _make_pdf(tmp_path / "dropped.pdf")
        mime = QMimeData()
        mime.setUrls([QUrl.fromLocalFile(str(pdf))])
        event = QDropEvent(
            QPointF(10.0, 10.0),
            Qt.DropAction.CopyAction,
            mime,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        )
        window.dropEvent(event)
        qapp.processEvents()
        assert window.file_list.get_files() == [pdf]


class TestMainWindowTrustValidationStatuses:
    @staticmethod
    def _signature(field_name: str, status: SignatureStatus) -> SignatureInfo:
        return SignatureInfo(
            signer_name="Test Signer",
            signer_email=None,
            signing_time=None,
            is_timestamp_valid=status == SignatureStatus.VALID,
            certificate_issuer="Test CA",
            certificate_serial="01",
            certificate_valid_from=None,
            certificate_valid_to=None,
            status=status,
            status_message=f"Message for {status.value}",
            field_name=field_name,
            covers_whole_document=True,
            is_modification_allowed=False,
            page_number=1,
            trusted=status == SignatureStatus.VALID,
            integrity_ok=status in (SignatureStatus.VALID, SignatureStatus.INTACT_UNTRUSTED),
            timestamp_trusted=status == SignatureStatus.VALID,
        )

    @staticmethod
    def _result(path: Path, status: SignatureStatus) -> ValidationResult:
        sig = TestMainWindowTrustValidationStatuses._signature("Signature1", status)
        valid = status == SignatureStatus.VALID
        return ValidationResult(
            file_path=path,
            is_signed=True,
            signature_count=1,
            all_valid=valid,
            all_trusted=valid,
            signatures=[sig],
        )

    def test_untrusted_row_uses_warning_status_without_invalid_label(self, make_window, tmp_path):
        window = make_window()
        pdf = _make_pdf(tmp_path / "untrusted.pdf")
        window.add_files([str(pdf)])
        window._apply_validation_result(self._result(pdf, SignatureStatus.INTACT_UNTRUSTED))
        assert window.file_list.get_status(pdf) == "warning"
        message = window.file_list.get_message(pdf)
        assert "Intact, untrusted signer" in message
        assert "intact_untrusted" not in message.lower()
        assert "invalid" not in message.lower()
        assert window.file_list.get_status(pdf) != "signed"

    def test_trusted_row_uses_signed_status(self, make_window, tmp_path):
        window = make_window()
        pdf = _make_pdf(tmp_path / "trusted.pdf")
        window.add_files([str(pdf)])
        window._apply_validation_result(self._result(pdf, SignatureStatus.VALID))
        assert window.file_list.get_status(pdf) == "signed"

    def test_finished_with_untrusted_reports_warning_not_invalid(self, make_window, tmp_path):
        window = make_window()
        pdf = _make_pdf(tmp_path / "untrusted.pdf")
        window._validation_active = True
        window._on_validation_finished([self._result(pdf, SignatureStatus.INTACT_UNTRUSTED)])
        message = window.job_panel.message_label.text()
        assert "untrusted" in message.lower()
        assert "some issues" not in message.lower()
        assert "invalid" not in message.lower()
        assert window.job_panel.status == "warning"
        assert window.job_panel.property("status") == "warning"
        assert window.toast.property("tone") == "warning"

    def test_finished_with_trusted_reports_success(self, make_window, tmp_path):
        window = make_window()
        pdf = _make_pdf(tmp_path / "trusted.pdf")
        window._validation_active = True
        window._on_validation_finished([self._result(pdf, SignatureStatus.VALID)])
        assert window.job_panel.status == "done"
        assert window.job_panel.property("status") == "success"
        assert "valid signature" in window.job_panel.message_label.text().lower()


class TestMainWindowSignatureFieldOptions:
    def test_sign_propagates_selected_field_and_replace_appearance(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "field.pdf")
        window.add_files([str(pdf)])
        captured: dict[str, object] = {}

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            import copy

            from pdfsigner.gui.models import SignFileResult, SignOutcome

            snapshot = copy.copy(request)
            snapshot.pdf_passwords = dict(request.pdf_passwords)
            captured["request"] = snapshot
            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=tmp_path / "field_signed.pdf",
                    )
                ],
                dry_run=True,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        options = SignatureOptionsResult(
            appearance=SignatureAppearance(
                visible=True,
                page="last",
                replace_field_appearance=True,
            ),
            template="default",
            metadata={"reason": "Approval", "location": "", "contact_info": ""},
            field_name="Sig1",
        )

        class FakeOptionsDialog:
            def __init__(self, *args, **kwargs):
                pass

            def exec(self):
                return QDialog.DialogCode.Accepted

            def get_result(self):
                return options

        monkeypatch.setattr("pdfsigner.gui.main_window.SignatureOptionsDialog", FakeOptionsDialog)
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: "request" in captured
            and not window._signing_active
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )
        request = captured["request"]
        assert request.field_name == "Sig1"
        assert request.replace_field_appearance is True
        assert request.appearance.replace_field_appearance is True
        assert request.template == "default"

    def test_options_dialog_receives_cached_pdf_passwords(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        _settings.dry_run = False
        pdf = _make_encrypted_pdf(tmp_path / "locked.pdf")
        window.add_files([str(pdf)])
        dialog_kwargs: dict[str, object] = {}

        monkeypatch.setattr(
            PasswordDialog,
            "ask_password",
            staticmethod(lambda parent, **kwargs: "pdf-secret"),
        )

        class FakeOptionsDialog:
            def __init__(self, *args, **kwargs):
                dialog_kwargs.update(kwargs)

            def exec(self):
                return QDialog.DialogCode.Rejected

            def get_result(self):
                return None

        monkeypatch.setattr("pdfsigner.gui.main_window.SignatureOptionsDialog", FakeOptionsDialog)
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: dialog_kwargs
            and not window._preflight_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )
        assert dialog_kwargs["pdf_passwords"] == {pdf.resolve(): "pdf-secret"}
        assert window._pdf_passwords == {}


class TestMainWindowBatchSigningPlan:
    def test_plan_built_in_worker_drives_dialog_and_sign_request(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        _settings, _store, qapp = gui_env
        window = make_window()
        first = _make_pdf(tmp_path / "first.pdf")
        second = _make_pdf(tmp_path / "second.pdf")
        window.add_files([str(first), str(second)])
        dialog_kwargs: dict[str, object] = {}
        captured: dict[str, object] = {}

        class FakeOptionsDialog:
            def __init__(self, *args, **kwargs):
                dialog_kwargs.update(kwargs)

            def exec(self):
                return QDialog.DialogCode.Accepted

            def get_result(self):
                plan = dialog_kwargs.get("plan")
                return SignatureOptionsResult(
                    appearance=SignatureAppearance(visible=False),
                    template="",
                    metadata={"reason": "", "location": "", "contact_info": ""},
                    plan=plan,
                )

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            import copy

            from pdfsigner.gui.models import SignFileResult, SignOutcome

            snapshot = copy.copy(request)
            snapshot.pdf_passwords = dict(request.pdf_passwords)
            captured["request"] = snapshot
            results = []
            for path in request.files:
                output = path.with_name(f"{path.stem}_signed.pdf")
                output.write_bytes(b"%PDF-1.4 signed")
                results.append(
                    SignFileResult(
                        success=True,
                        input_path=path,
                        output_path=output,
                        verified=True,
                        trusted=True,
                        pades_level="B-B",
                    )
                )
            return SignOutcome(
                total=len(results),
                successful=len(results),
                failed=0,
                results=results,
                dry_run=True,
            )

        monkeypatch.setattr("pdfsigner.gui.main_window.SignatureOptionsDialog", FakeOptionsDialog)
        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: "request" in captured
            and not window._signing_active
            and not window._preflight_active
            and not window._plan_loading
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )
        plan = dialog_kwargs["plan"]
        assert plan is not None
        assert len(plan.entries) == 2
        assert [entry.status for entry in plan.entries] == ["ready", "ready"]
        assert "pdf-secret" not in repr(plan)
        request = captured["request"]
        assert request.plan is not None
        assert [entry.input_path for entry in request.plan.entries] == [first, second]
        assert window.file_list.get_status(first) == "signed"
        assert window.file_list.get_status(first.with_name("first_signed.pdf")) == "signed"
        assert first.with_name("first_signed.pdf") in window._validation_cache
        assert window.job_panel.status == "done"

    def test_encrypted_preflight_password_is_used_for_plan_without_prompting_again(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        from tests.fixtures.form_pdf import create_pdf_with_fields

        _settings, _store, qapp = gui_env
        window = make_window()
        _settings.dry_run = False
        pdf = create_pdf_with_fields(
            tmp_path / "encrypted_fields.pdf",
            [{"name": "EncryptedSig", "page": 0, "rect": (50, 50, 200, 100)}],
            user_password="pdf-secret",  # noqa: S106
            owner_password="owner-secret",  # noqa: S106
        )
        window.add_files([str(pdf)])
        dialog_kwargs: dict[str, object] = {}
        prompts: list[str] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            prompts.append(title)
            return "pdf-secret"

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))

        class FakeOptionsDialog:
            def __init__(self, *args, **kwargs):
                dialog_kwargs.update(kwargs)

            def exec(self):
                return QDialog.DialogCode.Rejected

            def get_result(self):
                return None

        monkeypatch.setattr("pdfsigner.gui.main_window.SignatureOptionsDialog", FakeOptionsDialog)
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: dialog_kwargs
            and not window._preflight_active
            and not window._plan_loading
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=8.0,
        )
        assert prompts == ["PDF Password Required"]
        plan = dialog_kwargs["plan"]
        assert plan.entries[0].status == "ready"
        assert plan.entries[0].target == "field"
        assert plan.entries[0].field_name == "EncryptedSig"
        assert "pdf-secret" not in repr(plan)
        assert window._pdf_passwords == {}

    def test_plan_output_conflicts_use_batch_wide_conflict_dialog(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        from pdfsigner.core.signer.signing_plan import build_signing_plan
        from pdfsigner.gui.signature_options import plan_defaults_from_settings

        _settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "plan-conflict.pdf")
        existing = tmp_path / "plan-conflict_signed.pdf"
        existing.write_bytes(b"old signed output")
        window.add_files([str(pdf)])
        appearance = SignatureAppearance(visible=False)
        defaults = plan_defaults_from_settings(
            window.settings,
            appearance=appearance,
            template="",
            metadata={},
            overwrite=False,
        )
        plan = build_signing_plan([pdf], {}, defaults)
        options = SignatureOptionsResult(
            appearance=appearance,
            template="",
            metadata={"reason": "", "location": "", "contact_info": ""},
            plan=plan,
        )
        cert = _fake_certificates()[0]
        asked: list[list[Path]] = []

        def fake_ask(parent, paths):
            asked.append(list(paths))
            return ConflictChoice.CANCEL, False

        monkeypatch.setattr("pdfsigner.gui.main_window.ConflictDialog.ask", fake_ask)
        sign_calls: list[object] = []
        monkeypatch.setattr(
            "pdfsigner.gui.workers.sign_files",
            lambda *args, **kwargs: sign_calls.append(args),
        )
        window._start_signing(options, cert, "1234")

        assert asked == [[existing]]
        assert sign_calls == []
        assert window._signing_active is False
        assert existing.read_bytes() == b"old signed output"
        assert "Signing cancelled" in window.statusBar().currentMessage()

    def test_skipped_plan_rows_are_reported_as_warnings_not_failures(
        self, make_window, gui_env, tmp_path
    ):
        from pdfsigner.gui.models import SignFileResult, SignOutcome

        _settings, _store, qapp = gui_env
        window = make_window()
        signed_pdf = _make_pdf(tmp_path / "ready.pdf")
        skipped_pdf = _make_pdf(tmp_path / "skipped.pdf")
        window.add_files([str(signed_pdf), str(skipped_pdf)])
        output = tmp_path / "ready_signed.pdf"
        output.write_bytes(b"%PDF-1.4 signed")
        window._active_sign_files = [signed_pdf, skipped_pdf]
        window._active_preflight_failed = {}
        window._on_sign_finished(
            SignOutcome(
                total=2,
                successful=1,
                failed=0,
                skipped=1,
                skipped_files=[(skipped_pdf, "File not found")],
                results=[
                    SignFileResult(
                        success=True,
                        input_path=signed_pdf,
                        output_path=output,
                        verified=True,
                        trusted=True,
                        pades_level="B-B",
                    )
                ],
                dry_run=True,
            )
        )
        assert window.file_list.get_status(skipped_pdf) == "warning"
        assert "Skipped" in window.file_list.get_message(skipped_pdf)
        assert window.job_panel.status == "warning"
        assert "1 skipped" in window.job_panel.message_label.text()
        assert "File not found" in window.job_panel.warnings_label.toolTip()
        assert window.toast.property("tone") == "warning"

    def test_owner_password_retry_uses_blocker_codes_and_localized_prompt(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        from pyhanko.pdf_utils.crypt.permissions import StandardPermissions

        from pdfsigner import i18n
        from pdfsigner.core.signer.signing_plan import build_signing_plan
        from pdfsigner.gui.signature_options import plan_defaults_from_settings
        from tests.fixtures.form_pdf import create_pdf_with_fields

        _settings, _store, qapp = gui_env
        window = make_window()
        _settings.dry_run = False
        pdf = create_pdf_with_fields(
            tmp_path / "restricted.pdf",
            [],
            user_password="pdf-secret",  # noqa: S106
            owner_password="owner-secret",  # noqa: S106
            permissions=StandardPermissions.ALLOW_FORM_FILLING,
        )
        window.file_list.add_file(pdf)
        dialog_kwargs: dict[str, object] = {}
        prompts: list[dict[str, str]] = []
        previous = i18n._current_translation
        try:
            i18n.set_language("es")
            defaults = plan_defaults_from_settings(
                window.settings,
                appearance=SignatureAppearance(visible=False),
                template="",
                metadata={},
                overwrite=False,
            )
            plan = build_signing_plan([pdf], {pdf.resolve(): "pdf-secret"}, defaults)
            assert plan.entries[0].status == "blocked"
            assert "permission_create" in plan.entries[0].blocker_codes
            # The localized Spanish blocker text must not be required for retry.
            assert "permisos" in " ".join(plan.entries[0].blockers).lower()
            window._plan_defaults = defaults
            window._pdf_passwords[pdf.resolve()] = "pdf-secret"

            monkeypatch.setattr(
                PasswordDialog,
                "ask_password",
                staticmethod(lambda parent, **kwargs: prompts.append(kwargs) or None),
            )

            class FakeOptionsDialog:
                def __init__(self, *args, **kwargs):
                    dialog_kwargs.update(kwargs)

                def exec(self):
                    return QDialog.DialogCode.Rejected

                def get_result(self):
                    return None

            monkeypatch.setattr(
                "pdfsigner.gui.main_window.SignatureOptionsDialog",
                FakeOptionsDialog,
            )

            window._on_signing_plan_ready(plan)

            assert len(prompts) == 1
            combined = f"{prompts[0].get('title', '')} {prompts[0].get('message', '')}".lower()
            assert "propietario" in combined or "contraseña" in combined
            assert "owner password" not in combined
            assert dialog_kwargs.get("plan") is plan
        finally:
            i18n._current_translation = previous

    def test_skipped_plan_entry_does_not_trigger_conflict_dialog(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        from pdfsigner.core.signer.signing_plan import (
            SigningPlanOverride,
            build_signing_plan,
        )
        from pdfsigner.gui.models import SignOutcome
        from pdfsigner.gui.signature_options import plan_defaults_from_settings

        _settings, _store, qapp = gui_env
        window = make_window()
        pdf = _make_pdf(tmp_path / "skipped-conflict.pdf")
        existing = tmp_path / "skipped-conflict_signed.pdf"
        existing.write_bytes(b"keep me")
        window.add_files([str(pdf)])
        appearance = SignatureAppearance(visible=False)
        defaults = plan_defaults_from_settings(
            window.settings,
            appearance=appearance,
            template="",
            metadata={},
            overwrite=False,
        )
        plan = build_signing_plan(
            [pdf],
            {},
            defaults,
            {pdf: SigningPlanOverride(target="skip")},
        )
        assert plan.entries[0].status == "skipped"
        assert plan.entries[0].output_hint is not None
        options = SignatureOptionsResult(
            appearance=appearance,
            template="",
            metadata={"reason": "", "location": "", "contact_info": ""},
            plan=plan,
        )

        def fail_conflict(parent, paths):
            raise AssertionError("skipped entries must not prompt conflicts")

        monkeypatch.setattr("pdfsigner.gui.main_window.ConflictDialog.ask", fail_conflict)
        captured: dict[str, object] = {}

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            captured["plan"] = request.plan
            return SignOutcome(
                total=1,
                successful=0,
                failed=0,
                skipped=1,
                skipped_files=[(pdf, "Skipped by user")],
                results=[],
                dry_run=True,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        window._start_signing(options, _fake_certificates()[0], "1234")
        assert _wait_until(
            qapp,
            lambda: "plan" in captured
            and not window._signing_active
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=6.0,
        )
        assert captured["plan"] is not None
        assert captured["plan"].entries[0].status == "skipped"
        assert existing.read_bytes() == b"keep me"

    def test_stale_plan_worker_after_clear_files_is_ignored(
        self, make_window, gui_env, tmp_path, monkeypatch
    ):
        import threading

        from pdfsigner.gui import workers as workers_mod

        _settings, _store, qapp = gui_env
        window = make_window()
        old_pdf = _make_pdf(tmp_path / "old.pdf")
        new_pdf = _make_pdf(tmp_path / "new.pdf")
        old_started = threading.Event()
        release_old = threading.Event()
        original_build = workers_mod.build_signing_plan_for_files

        def gated_build(files, passwords, defaults, overrides=None):
            if files and Path(files[0]).name == "old.pdf":
                old_started.set()
                release_old.wait(5.0)
            return original_build(files, passwords, defaults, overrides)

        monkeypatch.setattr(
            "pdfsigner.gui.workers.build_signing_plan_for_files",
            gated_build,
        )
        seen_plans: list[object] = []

        class FakeOptionsDialog:
            def __init__(self, *args, **kwargs):
                seen_plans.append(kwargs.get("plan"))

            def exec(self):
                return QDialog.DialogCode.Rejected

            def get_result(self):
                return None

        monkeypatch.setattr(
            "pdfsigner.gui.main_window.SignatureOptionsDialog",
            FakeOptionsDialog,
        )
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")

        window.add_files([str(old_pdf)])
        assert _wait_until(
            qapp,
            lambda: not window._preflight_active
            and not window._plan_loading
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=6.0,
        )
        window.sign_files()
        assert _wait_until(qapp, old_started.is_set, timeout=6.0)

        window.clear_files()
        window.add_files([str(new_pdf)])
        assert _wait_until(
            qapp,
            lambda: not window._preflight_active
            and not window._plan_loading
            and not any(t.isRunning() for t in list(window._threads)),
            timeout=6.0,
        )
        window.sign_files()
        try:
            assert _wait_until(qapp, lambda: len(seen_plans) >= 1, timeout=6.0)
            assert seen_plans[0] is not None
            assert [Path(e.input_path).name for e in seen_plans[0].entries] == ["new.pdf"]
        finally:
            release_old.set()
        assert _wait_until(
            qapp,
            lambda: not any(t.isRunning() for t in list(window._threads)),
            timeout=6.0,
        )
        assert len(seen_plans) == 1
        assert [Path(e.input_path).name for e in seen_plans[0].entries] == ["new.pdf"]
