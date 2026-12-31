"""Tests for the PySide6 NSS setup wizard."""

from __future__ import annotations

import threading
import time

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QDialog, QLabel, QPushButton, QStackedWidget

from pdfsigner.core.setup import NSSSetup, SetupResult
from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.dialogs.nss_wizard import NSSSetupWizard

pytestmark = pytest.mark.gui


def _wait_until(predicate, timeout: float = 2.0) -> bool:
    """Process Qt events until ``predicate`` is true or the timeout expires."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        QApplication.processEvents()
        if predicate():
            return True
        time.sleep(0.005)
    QApplication.processEvents()
    return bool(predicate())


def _page_text(page) -> str:
    labels = page.findChildren(QLabel)
    return "\n".join(label.text() for label in labels)


def _has_checklist_icons(dialog: NSSSetupWizard) -> bool:
    """Return True when every checklist row pairs a check icon with text."""
    icons = getattr(dialog, "checklist_icons", [])
    if len(icons) != 3:
        return False
    for icon in icons:
        if not isinstance(icon, IconLabel) or icon._icon_name != "check":
            return False
        if icon.pixmap().isNull():
            return False
    return True


class TestNSSSetupWizardWelcome:
    def test_welcome_page_defaults(self, qapp, tmp_path):
        nss_path = tmp_path / ".nss"
        dialog = NSSSetupWizard(nss_path=nss_path)
        try:
            assert dialog.isModal()
            assert dialog.windowTitle() == "PDFSigner Setup"
            assert dialog.width() == 540
            assert dialog.height() == 500

            stack = dialog.findChild(QStackedWidget)
            assert stack is dialog.stack
            assert stack.count() == 4
            assert stack.currentWidget() is dialog.welcome_page

            welcome_text = _page_text(dialog.welcome_page)
            assert "Initial setup required" in welcome_text
            assert "NSS" in welcome_text
            assert "PKCS#11" in welcome_text
            assert "one-time setup" in welcome_text

            assert dialog.cancel_button.text() == "Cancel"
            assert dialog.setup_button.text() == "Set Up"
            assert dialog.setup_button.isDefault()

            assert dialog.cancel_button.objectName() == "ghostButton"
            assert dialog.setup_button.objectName() == "primaryButton"
            assert not dialog.cancel_button.icon().isNull()
            assert not dialog.setup_button.icon().isNull()
            assert dialog.styleSheet() == ""

            assert dialog.checker.nss_path == nss_path
            assert dialog.setup.nss_path == nss_path
        finally:
            dialog.deleteLater()

    def test_welcome_uses_themed_icons_and_checklist_rows(self, qapp):
        dialog = NSSSetupWizard()
        try:
            welcome_text = _page_text(dialog.welcome_page)
            assert "✓" not in welcome_text
            assert "No certificate required" in welcome_text
            assert "Token auto-detected" in welcome_text
            assert "Data stays local" in welcome_text

            assert _has_checklist_icons(dialog)
            assert isinstance(dialog.welcome_icon, IconLabel)
            assert dialog.welcome_icon._icon_name == "shield"
            assert not dialog.welcome_icon.pixmap().isNull()
            assert dialog.welcome_title.objectName() == "dialogTitle"
        finally:
            dialog.deleteLater()

    def test_cancel_rejects_when_idle(self, qapp):
        dialog = NSSSetupWizard()
        try:
            dialog.show()
            assert dialog.isVisible()
            dialog.cancel_button.click()
            assert not dialog.isVisible()
            assert dialog.result() == QDialog.DialogCode.Rejected
        finally:
            dialog.deleteLater()

    def test_reject_and_close_allowed_when_idle(self, qapp):
        dialog = NSSSetupWizard()
        try:
            dialog.show()
            dialog.reject()
            assert dialog.result() == QDialog.DialogCode.Rejected
        finally:
            dialog.deleteLater()

        dialog2 = NSSSetupWizard()
        try:
            dialog2.show()
            dialog2.close()
            assert not dialog2.isVisible()
            assert dialog2.result() == QDialog.DialogCode.Rejected
        finally:
            dialog2.deleteLater()


class TestNSSSetupWizardSuccess:
    def test_successful_setup_then_start_emits_signal(self, qapp, monkeypatch):
        calls: list[NSSSetup] = []

        def fake_create_database(self):
            calls.append(self)
            return SetupResult(success=True, message="Security database created")

        monkeypatch.setattr(NSSSetup, "create_database", fake_create_database)

        dialog = NSSSetupWizard()
        completed: list[bool] = []
        dialog.setup_completed.connect(lambda: completed.append(True))
        try:
            dialog.show()
            dialog.setup_button.click()

            assert dialog.stack.currentWidget() is dialog.progress_page
            # Clicking Set Up again or re-entering the slot must not start twice.
            dialog._start_setup()

            assert _wait_until(lambda: dialog.stack.currentWidget() is dialog.success_page)
            assert len(calls) == 1
            assert dialog.setup is calls[0]
            assert completed == []

            success_text = _page_text(dialog.success_page)
            assert "Setup complete" in success_text
            assert "Security database created successfully!" in success_text
            assert dialog.start_button.text() == "Start PDFSigner"
            assert dialog.start_button.objectName() == "primaryButton"
            assert not dialog.start_button.icon().isNull()
            assert isinstance(dialog.success_icon, IconLabel)
            assert dialog.success_icon._icon_name == "certificate"
            assert not dialog.success_icon.pixmap().isNull()
            assert dialog.success_title.objectName() == "dialogTitle"

            dialog.start_button.click()
            assert completed == [True]
            assert dialog.result() == QDialog.DialogCode.Accepted
            assert not dialog.isVisible()
        finally:
            dialog.deleteLater()


class TestNSSSetupWizardFailure:
    @pytest.mark.parametrize(
        ("error_type", "message", "expected_detail"),
        [
            ("permission", "Permission denied", "permissions"),
            ("timeout", "Setup timed out", "timed out"),
            ("unknown", "Boom", "unexpected error"),
        ],
    )
    def test_failure_shows_error_page(
        self,
        qapp,
        monkeypatch,
        error_type,
        message,
        expected_detail,
    ):
        monkeypatch.setattr(
            NSSSetup,
            "create_database",
            lambda self: SetupResult(
                success=False,
                message=message,
                error_type=error_type,
            ),
        )
        dialog = NSSSetupWizard()
        try:
            dialog.setup_button.click()
            assert _wait_until(lambda: dialog.stack.currentWidget() is dialog.error_page)
            error_text = _page_text(dialog.error_page)
            assert "Setup failed" in error_text
            assert message in dialog.error_label.text()
            assert expected_detail in dialog.error_detail_label.text().lower()
            assert dialog._setup_running is False
            assert isinstance(dialog.error_icon, IconLabel)
            assert dialog.error_icon._icon_name == "alert-triangle"
            assert not dialog.error_icon.pixmap().isNull()
            assert dialog.error_title.objectName() == "dialogTitle"
            assert dialog.retry_button.objectName() == "primaryButton"
            assert dialog.quit_button.objectName() == "ghostButton"
            assert not dialog.retry_button.icon().isNull()
            assert not dialog.quit_button.icon().isNull()
        finally:
            dialog.deleteLater()

    def test_not_found_shows_install_instructions(self, qapp, monkeypatch):
        monkeypatch.setattr(
            NSSSetup,
            "create_database",
            lambda self: SetupResult(
                success=False,
                message="certutil not found",
                error_type="not_found",
            ),
        )
        dialog = NSSSetupWizard()
        try:
            monkeypatch.setattr(
                dialog.checker,
                "get_install_instructions",
                lambda: "INSTALL-NSS-TOOLS-INSTRUCTIONS",
            )
            dialog.setup_button.click()
            assert _wait_until(lambda: dialog.stack.currentWidget() is dialog.error_page)
            detail = dialog.error_detail_label.text()
            assert "NSS tools are not installed" in detail
            assert "INSTALL-NSS-TOOLS-INSTRUCTIONS" in detail
        finally:
            dialog.deleteLater()

    def test_retry_reruns_setup_and_can_succeed(self, qapp, monkeypatch):
        results = [
            SetupResult(success=False, message="First failure", error_type="permission"),
            SetupResult(success=True, message="Now works"),
        ]
        calls: list[int] = []

        def fake_create_database(self):
            calls.append(1)
            return results[len(calls) - 1]

        monkeypatch.setattr(NSSSetup, "create_database", fake_create_database)

        dialog = NSSSetupWizard()
        try:
            dialog.setup_button.click()
            assert _wait_until(lambda: dialog.stack.currentWidget() is dialog.error_page)
            assert len(calls) == 1

            dialog.retry_button.click()
            assert _wait_until(lambda: dialog.stack.currentWidget() is dialog.success_page)
            assert len(calls) == 2
            assert dialog.error_label.text() == ""
            assert dialog.error_detail_label.text() == ""
        finally:
            dialog.deleteLater()

    def test_quit_from_error_page_rejects(self, qapp, monkeypatch):
        monkeypatch.setattr(
            NSSSetup,
            "create_database",
            lambda self: SetupResult(
                success=False,
                message="Failed",
                error_type="unknown",
            ),
        )
        dialog = NSSSetupWizard()
        try:
            dialog.show()
            dialog.setup_button.click()
            assert _wait_until(lambda: dialog.stack.currentWidget() is dialog.error_page)
            assert dialog.quit_button.text() == "Quit"
            assert dialog.quit_button.objectName() == "ghostButton"
            dialog.quit_button.click()
            assert dialog.result() == QDialog.DialogCode.Rejected
            assert not dialog.isVisible()
        finally:
            dialog.deleteLater()


class TestNSSSetupWizardThreading:
    def test_close_and_reject_blocked_while_running(self, qapp, monkeypatch):
        started = threading.Event()
        release = threading.Event()
        finished = threading.Event()

        def blocking_create_database(self):
            started.set()
            try:
                release.wait(5.0)
            finally:
                finished.set()
            return SetupResult(success=True, message="ok")

        monkeypatch.setattr(NSSSetup, "create_database", blocking_create_database)

        dialog = NSSSetupWizard()
        try:
            dialog.show()
            dialog.setup_button.click()
            assert started.wait(2.0)
            QApplication.processEvents()
            assert dialog.stack.currentWidget() is dialog.progress_page
            assert dialog._setup_running is True

            # Double starts are ignored while the worker is running.
            dialog._start_setup()

            # Both reject() and window close must be blocked while running.
            dialog.reject()
            assert dialog.isVisible()
            dialog.close()
            assert dialog.isVisible()
            assert dialog._setup_running is True

            release.set()
            assert _wait_until(lambda: dialog.stack.currentWidget() is dialog.success_page)
            assert finished.is_set()
            assert dialog._setup_running is False

            # Closing is allowed once setup has finished.
            dialog.reject()
            assert not dialog.isVisible()
            assert dialog.result() == QDialog.DialogCode.Rejected
        finally:
            release.set()
            if not _wait_until(lambda: not dialog._setup_running, timeout=3.0):
                dialog._stop_worker_thread()
            dialog.deleteLater()

    def test_worker_exception_becomes_unknown_error(self, qapp, monkeypatch):
        def raising_create_database(self):
            raise RuntimeError("unexpected crash")

        monkeypatch.setattr(NSSSetup, "create_database", raising_create_database)

        dialog = NSSSetupWizard()
        try:
            dialog.setup_button.click()
            assert _wait_until(lambda: dialog.stack.currentWidget() is dialog.error_page)
            assert "unexpected crash" in dialog.error_label.text()
            assert "unexpected error" in dialog.error_detail_label.text().lower()
        finally:
            dialog.deleteLater()

    def test_progress_page_has_indeterminate_bar(self, qapp):
        dialog = NSSSetupWizard()
        try:
            bar = dialog.progress_bar
            assert bar.minimum() == 0
            assert bar.maximum() == 0
            assert dialog.progress_page.findChild(QPushButton) is None
        finally:
            dialog.deleteLater()

    def test_dialog_is_qt_and_not_gtk(self):
        from PySide6.QtWidgets import QDialog as QtDialog

        assert issubclass(NSSSetupWizard, QtDialog)
        assert Qt.Key.Key_Escape is not None
