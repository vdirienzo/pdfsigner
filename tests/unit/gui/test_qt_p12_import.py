"""Tests for the GUI PKCS#12 import, password dialog and P12 signing flow."""

from __future__ import annotations

import time
from pathlib import Path
from unittest.mock import MagicMock

import fitz
import pytest
from PySide6.QtCore import Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QDialog, QLineEdit, QMessageBox

from pdfsigner.config.settings import Settings
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.exceptions import CertificatePasswordError
from pdfsigner.gui import services
from pdfsigner.gui.dialogs.conflict_dialog import ConflictChoice
from pdfsigner.gui.dialogs.password_dialog import PasswordDialog, ask_password
from pdfsigner.gui.models import CertificateChoice
from pdfsigner.gui.recent_files import RecentFilesStore
from pdfsigner.gui.recent_pkcs12 import RecentPkcs12Profile, RecentPkcs12Store
from pdfsigner.gui.signature_options import SignatureOptionsResult
from pdfsigner.gui.widgets.cert_selector import CertificateSelectorWidget
from tests.fixtures.test_certificates import create_basic_pkcs12

pytestmark = pytest.mark.gui


def _wait_until(qapp, predicate, timeout: float = 6.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        qapp.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    qapp.processEvents()
    return bool(predicate())


def _threads_idle(window) -> bool:
    return not window._preflight_active and not any(
        thread.isRunning() for thread in list(window._threads)
    )


def _make_pdf(path: Path, pages: int = 1) -> Path:
    doc = fitz.open()
    try:
        for index in range(pages):
            page = doc.new_page(width=400, height=600)
            page.insert_text((72, 72), f"P12 GUI test page {index + 1}")
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _token_certificates() -> list[CertificateChoice]:
    return [
        CertificateChoice(
            label="Token Signer",
            display_name="Token Signer",
            subject="CN=Token Signer,O=PDFSigner Tests",
            issuer="CN=Test CA,O=PDFSigner Tests",
            serial_number="ABC123",
            not_before="2024-01-01T00:00:00+00:00",
            not_after="2032-01-01T00:00:00+00:00",
            pkcs11_id=b"TEST-CERT-ID",
            days_until_expiry=365,
        ),
        CertificateChoice(
            label="Second Signer",
            display_name="Second Signer",
            subject="CN=Second Signer,O=PDFSigner Tests",
            issuer="CN=Test CA,O=PDFSigner Tests",
            serial_number="DEF456",
            not_before="2024-01-01T00:00:00+00:00",
            not_after="2032-01-01T00:00:00+00:00",
            pkcs11_id=b"SECOND-ID",
            days_until_expiry=30,
            is_expiring_soon=True,
        ),
    ]


def _options_result() -> SignatureOptionsResult:
    return SignatureOptionsResult(
        appearance=SignatureAppearance(visible=False),
        template="default",
        metadata={"reason": "Approval", "location": "Buenos Aires", "contact_info": ""},
    )


def _patch_options_dialog(monkeypatch, result: SignatureOptionsResult | None = None):
    options = result or _options_result()

    class FakeOptionsDialog:
        def __init__(self, *args, **kwargs):
            pass

        def exec(self):
            return QDialog.DialogCode.Accepted

        def get_result(self):
            return options

    monkeypatch.setattr("pdfsigner.gui.main_window.SignatureOptionsDialog", FakeOptionsDialog)
    return options


@pytest.fixture(scope="module")
def p12_credentials(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:
    directory = tmp_path_factory.mktemp("gui_p12_import")
    path, password = create_basic_pkcs12(directory / "signer.p12")
    return path, password


@pytest.fixture(scope="module")
def p12_choice(p12_credentials: tuple[Path, str]) -> CertificateChoice:
    path, password = p12_credentials
    certs = services.load_certificates(
        dry_run=False,
        p12_path=path,
        p12_password=password,
    )
    return certs[0]


@pytest.fixture
def window_factory(qapp, tmp_path, monkeypatch):
    created: list[object] = []

    def _create(*, dry_run: bool = False, settings_overrides: dict | None = None):
        nss_dir = tmp_path / f".nss-{len(created)}"
        nss_dir.mkdir()
        values = {
            "nss_db_path": nss_dir,
            "dry_run": dry_run,
            "recent_files_enabled": False,
            "pin_cache_enabled": True,
            "system_notifications_enabled": False,
            "log_level": "WARNING",
            "theme": "light",
            "signature_template": "default",
        }
        if settings_overrides:
            values.update(settings_overrides)
        settings = Settings(**values)
        monkeypatch.setattr("pdfsigner.config.settings._settings", settings)
        store = RecentFilesStore(path=tmp_path / f"recent-{len(created)}.json")
        monkeypatch.setattr("pdfsigner.gui.main_window.get_recent_files_store", lambda: store)
        recent_p12_store = RecentPkcs12Store(path=tmp_path / f"recent-p12-{len(created)}.json")
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.get_recent_pkcs12_store",
            lambda: recent_p12_store,
        )
        errors: list[tuple[str, str]] = []
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QMessageBox.critical",
            lambda parent, title, message: errors.append((title, message))
            or QMessageBox.StandardButton.Ok,
        )
        if dry_run:
            monkeypatch.setattr(
                "pdfsigner.gui.workers.load_certificates",
                lambda **kwargs: _token_certificates(),
            )
        from pdfsigner.gui.main_window import MainWindow

        window = MainWindow()
        created.append(window)
        if dry_run:
            assert _wait_until(
                qapp,
                lambda: not window._cert_loading
                and window.cert_selector.selected_certificate() is not None,
            )
        return window, settings, errors

    yield _create
    for window in created:
        window.close()
        window.deleteLater()
    qapp.processEvents()


class TestPasswordDialog:
    def test_masks_password_toggle_accessibility_and_error(self, qapp: object) -> None:
        dialog = PasswordDialog(
            title="PKCS#12 Password",
            message="Enter the password for signer.p12:",
            placeholder="PKCS#12 password",
            error="Incorrect password",
        )
        try:
            assert dialog.windowTitle() == "PKCS#12 Password"
            assert dialog.isModal() is True
            assert dialog.accessibleName() == "PKCS#12 Password"
            assert "signer.p12" in dialog.accessibleDescription()
            assert dialog.password_entry.objectName() == "password_entry"
            assert dialog.password_entry.echoMode() == QLineEdit.EchoMode.Password
            assert dialog.password_entry.placeholderText() == "PKCS#12 password"
            assert dialog.password_entry.accessibleName()
            assert dialog.password_entry.accessibleDescription()
            assert dialog.show_password_toggle.text() == "Show password"
            assert dialog.show_password_toggle.accessibleName()
            assert dialog.ok_button.text() == "OK"
            assert dialog.ok_button.isDefault() is True
            assert dialog.ok_button.accessibleName()
            assert dialog.ok_button.accessibleDescription()
            assert dialog.cancel_button.isDefault() is False
            assert dialog.cancel_button.autoDefault() is False
            assert dialog.error_label.text() == "Incorrect password"
            assert dialog.error_label.accessibleName()

            dialog.show()
            qapp.processEvents()
            assert dialog.error_label.isHidden() is False

            hidden_icon = dialog.show_password_toggle.icon().cacheKey()
            description = dialog.show_password_toggle.accessibleDescription()
            dialog.show_password_toggle.setChecked(True)
            assert dialog.password_entry.echoMode() == QLineEdit.EchoMode.Normal
            assert dialog.show_password_toggle.icon().cacheKey() != hidden_icon
            assert dialog.show_password_toggle.accessibleDescription() != description
            dialog.show_password_toggle.setChecked(False)
            assert dialog.password_entry.echoMode() == QLineEdit.EchoMode.Password
            assert dialog.show_password_toggle.icon().cacheKey() == hidden_icon
        finally:
            dialog.close()
            dialog.deleteLater()
            qapp.processEvents()

    def test_return_accepts_and_escape_cancels(self, qapp: object) -> None:
        dialog = PasswordDialog(title="Password", message="Enter password")
        dialog.show()
        qapp.processEvents()
        dialog.password_entry.setFocus()
        dialog.password_entry.setText("secret")
        QTest.keyClick(dialog.password_entry, Qt.Key.Key_Return)
        qapp.processEvents()
        assert dialog.result() == QDialog.DialogCode.Accepted
        assert dialog.get_password() == "secret"
        assert dialog.password == "secret"  # noqa: S105

        cancelled = PasswordDialog(title="Password", message="Enter password")
        cancelled.show()
        qapp.processEvents()
        QTest.keyClick(cancelled, Qt.Key.Key_Escape)
        qapp.processEvents()
        assert cancelled.result() == QDialog.DialogCode.Rejected

        button_cancelled = PasswordDialog(title="Password", message="Enter password")
        button_cancelled.cancel_button.click()
        assert button_cancelled.result() == QDialog.DialogCode.Rejected
        dialog.deleteLater()
        cancelled.deleteLater()
        button_cancelled.deleteLater()
        qapp.processEvents()

    def test_accepts_empty_password_show_error_and_clear(self, qapp: object) -> None:
        dialog = PasswordDialog(title="Password", message="Enter password")
        try:
            dialog.show()
            qapp.processEvents()
            dialog.accept()
            assert dialog.result() == QDialog.DialogCode.Accepted
            assert dialog.get_password() == ""

            dialog.show_error("Wrong password")
            assert dialog.error_label.text() == "Wrong password"
            assert dialog.error_label.isHidden() is False
            dialog.password_entry.setText("new")
            qapp.processEvents()
            assert dialog.error_label.isHidden() is True
            dialog.clear()
            assert dialog.get_password() == ""
        finally:
            dialog.close()
            dialog.deleteLater()
            qapp.processEvents()

    def test_static_ask_password_returns_value_or_none(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        captured: dict[str, object] = {}

        def fake_exec_accepted(dialog: PasswordDialog) -> QDialog.DialogCode:
            captured["title"] = dialog.windowTitle()
            captured["message"] = dialog.message_label.text()
            captured["placeholder"] = dialog.password_entry.placeholderText()
            captured["error"] = dialog.error_label.text()
            assert dialog.error_label.isHidden() is False
            dialog.password_entry.setText("p12-secret")
            return QDialog.DialogCode.Accepted

        monkeypatch.setattr(PasswordDialog, "exec", fake_exec_accepted)
        result = PasswordDialog.ask_password(
            None,
            title="Import PKCS#12 Certificate",
            message="Enter the password for file.p12:",
            placeholder="PKCS#12 password",
            error="Wrong password",
        )
        assert result == "p12-secret"
        assert captured == {
            "title": "Import PKCS#12 Certificate",
            "message": "Enter the password for file.p12:",
            "placeholder": "PKCS#12 password",
            "error": "Wrong password",
        }

        monkeypatch.setattr(
            PasswordDialog,
            "exec",
            lambda dialog: QDialog.DialogCode.Rejected,
        )
        assert (
            ask_password(
                None,
                title="Password",
                message="Enter password",
            )
            is None
        )


class TestCertificateSelectorP12:
    def test_import_signal_button_and_enable_state(self, qapp: object) -> None:
        widget = CertificateSelectorWidget()
        try:
            assert widget.import_button.text() == "Import .p12…"
            assert widget.import_button.objectName() == "ghostButton"
            assert widget.import_button.accessibleName()
            assert widget.import_button.accessibleDescription()
            assert not widget.import_button.icon().isNull()
            requested: list[bool] = []
            widget.import_requested.connect(lambda: requested.append(True))
            widget.import_button.click()
            assert requested == [True]

            widget.set_import_enabled(False)
            assert widget.import_button.isEnabled() is False
            assert "simulation mode" in widget.import_button.toolTip()
            widget.set_import_enabled(True)
            assert widget.import_button.isEnabled() is True
            assert "PKCS#12" in widget.import_button.toolTip()

            widget.set_loading(True)
            assert widget.import_button.isEnabled() is False
            widget.set_loading(False)
            assert widget.import_button.isEnabled() is True
        finally:
            widget.deleteLater()
            qapp.processEvents()

    def test_selection_key_and_origin_details(self, qapp: object, tmp_path: Path) -> None:
        widget = CertificateSelectorWidget()
        try:
            token = _token_certificates()[0]
            first = CertificateChoice(
                label="First",
                display_name="First",
                subject="CN=First",
                issuer="CN=Issuer",
                serial_number="01",
                not_before="2026-01-01T00:00:00+00:00",
                not_after="2030-01-01T00:00:00+00:00",
                pkcs11_id=b"",
                days_until_expiry=365,
                source="pkcs12",
                p12_path=tmp_path / "first.p12",
            )
            second = CertificateChoice(
                label="Second",
                display_name="Second",
                subject="CN=Second",
                issuer="CN=Issuer",
                serial_number="02",
                not_before="2026-01-01T00:00:00+00:00",
                not_after="2030-01-01T00:00:00+00:00",
                pkcs11_id=b"",
                days_until_expiry=365,
                source="pkcs12",
                p12_path=tmp_path / "second.p12",
            )
            widget.set_certificates([token, first, second])
            assert widget.select_by_key(second.selection_key) is True
            assert widget.selected_certificate() == second
            assert "second.p12" in widget.details_label.text()
            assert "PKCS#12" in widget.details_label.text()
            assert "second.p12" in widget.combo.toolTip()

            updated_second = CertificateChoice(
                label="Second Updated",
                display_name="Second Updated",
                subject="CN=Second",
                issuer="CN=Issuer",
                serial_number="02",
                not_before="2026-01-01T00:00:00+00:00",
                not_after="2030-01-01T00:00:00+00:00",
                pkcs11_id=b"",
                days_until_expiry=300,
                source="pkcs12",
                p12_path=tmp_path / "second.p12",
            )
            widget.set_certificates([updated_second, first, token])
            assert widget.selected_certificate() == updated_second

            widget.select_by_key(token.selection_key)
            assert "Source: USB token" in widget.details_label.text()
            assert "Source: USB token" in widget.combo.toolTip()
        finally:
            widget.deleteLater()
            qapp.processEvents()


class TestMainWindowP12:
    def test_import_loads_card_without_pin_or_pin_cache(
        self,
        window_factory,
        p12_credentials: tuple[Path, str],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from PySide6.QtWidgets import QApplication

        window, settings, errors = window_factory(dry_run=False)
        p12_path, password = p12_credentials
        app = QApplication.instance()
        assert app is not None

        file_dialog_calls: list[tuple[object, str]] = []

        def fake_open(parent, title, directory, selected_filter):
            file_dialog_calls.append((title, selected_filter))
            return str(p12_path), selected_filter

        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QFileDialog.getOpenFileName",
            fake_open,
        )

        def fail_ask_pin(*args, **kwargs):
            raise AssertionError("PKCS#12 import must not request a token PIN")

        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", fail_ask_pin)
        password_calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            password_calls.append(
                {
                    "title": title,
                    "message": message,
                    "placeholder": placeholder,
                    "error": error,
                }
            )
            return password

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        cache = MagicMock()
        cache.store.side_effect = AssertionError("PKCS#12 must not store a PIN")
        monkeypatch.setattr("pdfsigner.gui.main_window.get_pin_cache", lambda *a, **k: cache)
        assert settings.pin_cache_enabled is True

        window._import_p12_certificate()
        assert _wait_until(
            app,
            lambda: not window._cert_loading
            and window.cert_selector.selected_certificate() is not None
            and _threads_idle(window),
        )

        assert len(file_dialog_calls) == 1
        assert file_dialog_calls[0][1] == "PKCS#12 certificates (*.p12 *.pfx)"
        assert password_calls == [
            {
                "title": "Import PKCS#12 Certificate",
                "message": f"Enter the password for {p12_path.name}:",
                "placeholder": "PKCS#12 password",
                "error": None,
            }
        ]
        certificate = window.cert_selector.selected_certificate()
        assert certificate is not None
        assert certificate.source == "pkcs12"
        assert certificate.p12_path == p12_path
        assert certificate.pkcs11_id == b""
        assert certificate.display_name == "Test Signer"
        details = window.cert_selector.details_label.text()
        assert p12_path.name in details
        assert "PKCS#12" in details
        assert p12_path.name in window.cert_selector.combo.toolTip()
        cache.store.assert_not_called()
        cache.get.assert_not_called()
        assert errors == []
        assert window._p12_import_path is None
        assert window._cert_load_p12_path is None
        assert window.cert_selector.import_button.isEnabled() is True

    def test_wrong_password_retries_with_inline_error(
        self,
        window_factory,
        p12_credentials: tuple[Path, str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance()
        window, _settings, errors = window_factory(dry_run=False)
        p12_path, password = p12_credentials
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QFileDialog.getOpenFileName",
            lambda *args, **kwargs: (str(p12_path), "PKCS#12 certificates (*.p12 *.pfx)"),
        )
        passwords = iter(["wrong-password", password])
        calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            calls.append({"title": title, "message": message, "error": error})
            return next(passwords)

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))

        window._import_p12_certificate()
        assert _wait_until(
            app,
            lambda: len(calls) == 2
            and not window._cert_loading
            and window.cert_selector.selected_certificate() is not None
            and _threads_idle(window),
        )

        assert calls[0]["error"] is None
        assert calls[1]["error"] is not None
        assert "password" in str(calls[1]["error"]).lower()
        certificate = window.cert_selector.selected_certificate()
        assert certificate is not None
        assert certificate.source == "pkcs12"
        assert certificate.p12_path == p12_path
        assert errors == []
        assert window._p12_import_path is None

    def test_cancel_after_wrong_password_keeps_previous_selection(
        self,
        window_factory,
        p12_credentials: tuple[Path, str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance()
        window, _settings, errors = window_factory(dry_run=False)
        token_certs = _token_certificates()
        window.cert_selector.set_certificates(token_certs)
        assert window.cert_selector.select_by_id(b"SECOND-ID") is True
        previous = window.cert_selector.selected_certificate()
        assert previous is not None
        p12_path, _password = p12_credentials
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QFileDialog.getOpenFileName",
            lambda *args, **kwargs: (str(p12_path), "PKCS#12 certificates (*.p12 *.pfx)"),
        )
        responses = iter(["wrong-password", None])
        calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            calls.append({"error": error})
            return next(responses)

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))

        window._import_p12_certificate()
        assert _wait_until(
            app,
            lambda: len(calls) == 2
            and not window._cert_loading
            and _threads_idle(window)
            and window.cert_selector.selected_certificate() == previous,
        )

        assert calls[0]["error"] is None
        assert calls[1]["error"]
        assert window.cert_selector.selected_certificate() == previous
        assert window.cert_selector.selected_certificate().source == "token"
        assert window.cert_selector.combo.count() == 2
        assert window._p12_import_path is None
        assert window._p12_import_previous is None
        assert "cancelled" in window.statusBar().currentMessage().lower()
        assert errors == []

    def test_import_disabled_in_dry_run_with_feedback(
        self,
        window_factory,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        window, settings, _errors = window_factory(dry_run=True)
        assert window.cert_selector.import_button.isEnabled() is False
        assert "simulation mode" in window.cert_selector.import_button.toolTip()

        def fail_file_dialog(*args, **kwargs):
            raise AssertionError("dry-run must not open the PKCS#12 chooser")

        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QFileDialog.getOpenFileName",
            fail_file_dialog,
        )
        window._import_p12_certificate()
        assert "simulation mode" in window.statusBar().currentMessage().lower()
        assert "simulation mode" in window.toast.message_label.text().lower()

        updated = settings.model_copy(update={"dry_run": False})
        window._on_settings_saved(updated)
        assert window.cert_selector.import_button.isEnabled() is True
        assert "PKCS#12" in window.cert_selector.import_button.toolTip()

    def test_refresh_returns_to_token_certificates(
        self,
        window_factory,
        p12_choice: CertificateChoice,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from PySide6.QtWidgets import QApplication

        from pdfsigner.gui import workers

        app = QApplication.instance()
        window, _settings, _errors = window_factory(dry_run=False)
        window.cert_selector.set_certificates([p12_choice])
        window._p12_import_path = p12_choice.p12_path
        assert window.cert_selector.selected_certificate().source == "pkcs12"

        loader_calls: list[dict[str, object]] = []

        def fake_loader(**kwargs):
            loader_calls.append(kwargs)
            return _token_certificates()

        monkeypatch.setattr(workers, "load_certificates", fake_loader)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")

        window.refresh_certificates()
        assert _wait_until(
            app,
            lambda: loader_calls
            and not window._cert_loading
            and _threads_idle(window)
            and window.cert_selector.selected_certificate() is not None,
        )

        assert loader_calls[0]["pin"] == "1234"
        assert loader_calls[0]["p12_path"] is None
        assert loader_calls[0]["p12_password"] is None
        selected = window.cert_selector.selected_certificate()
        assert selected is not None
        assert selected.source == "token"
        assert selected.p12_path is None
        assert selected.pkcs11_id == b"TEST-CERT-ID"
        assert "Source: USB token" in window.cert_selector.details_label.text()
        assert window._p12_import_path is None
        assert window.cert_selector.combo.count() == 2

    def test_malformed_p12_shows_load_error_without_password_retry(
        self,
        window_factory,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance()
        window, _settings, errors = window_factory(dry_run=False)
        malformed = tmp_path / "broken.p12"
        malformed.write_bytes(b"definitely not pkcs12")
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QFileDialog.getOpenFileName",
            lambda *args, **kwargs: (str(malformed), "PKCS#12 certificates (*.p12 *.pfx)"),
        )
        password_calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            password_calls.append({"error": error})
            return "irrelevant"

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))

        window._import_p12_certificate()
        assert _wait_until(
            app,
            lambda: errors and not window._cert_loading and _threads_idle(window),
        )

        assert len(password_calls) == 1
        assert password_calls[0]["error"] is None
        assert errors[0][0] == "Certificate error"
        assert "valid PKCS#12" in errors[0][1]
        assert window.cert_selector.selected_certificate() is None
        assert "PKCS#12" in window.cert_selector.details_label.text()
        assert window._p12_import_path is None

    def test_p12_signing_prompts_password_without_pin_or_cache(
        self,
        window_factory,
        p12_choice: CertificateChoice,
        p12_credentials: tuple[Path, str],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from PySide6.QtWidgets import QApplication

        from pdfsigner.gui.models import SignFileResult, SignOutcome

        app = QApplication.instance()
        window, settings, errors = window_factory(dry_run=False)
        assert settings.pin_cache_enabled is True
        p12_path, password = p12_credentials
        window.cert_selector.set_certificates([p12_choice])
        pdf = _make_pdf(tmp_path / "p12-sign.pdf")
        window.add_files([str(pdf)])
        _patch_options_dialog(monkeypatch)

        def fail_ask_pin(*args, **kwargs):
            raise AssertionError("PKCS#12 signing must not request a token PIN")

        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", fail_ask_pin)
        password_calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            password_calls.append(
                {
                    "title": title,
                    "message": message,
                    "placeholder": placeholder,
                    "error": error,
                }
            )
            return password

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        cache = MagicMock()
        cache.store.side_effect = AssertionError("PKCS#12 must not store a PIN")
        monkeypatch.setattr("pdfsigner.gui.main_window.get_pin_cache", lambda *a, **k: cache)
        captured: dict[str, object] = {}

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            captured["request"] = request
            captured["source"] = request.certificate_source
            captured["path"] = request.p12_path
            captured["password"] = request.p12_password
            captured["pin"] = request.pin
            captured["files"] = list(request.files)
            captured["overwrite"] = request.overwrite
            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=tmp_path / "p12-sign_signed.pdf",
                        verified=True,
                        trusted=True,
                        pades_level="B-B",
                    )
                ],
                dry_run=False,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)

        window.sign_files()
        assert _wait_until(
            app,
            lambda: "request" in captured and not window._signing_active and _threads_idle(window),
        )

        assert len(password_calls) == 1
        assert password_calls[0]["title"] == "PKCS#12 Password"
        assert p12_path.name in str(password_calls[0]["message"])
        assert password_calls[0]["error"] is None
        assert captured["source"] == "pkcs12"
        assert captured["path"] == p12_path
        assert captured["password"] == password
        assert captured["pin"] == ""
        assert captured["files"] == [pdf]
        assert captured["overwrite"] is False
        assert captured["request"].p12_password == ""
        assert captured["request"].pin == ""
        cache.store.assert_not_called()
        cache.get.assert_not_called()
        assert window._sign_pin is None
        assert window._sign_source == "token"
        assert errors == []
        assert window.file_list.get_status(pdf) == "signed"

    def test_p12_password_rejected_retries_preserving_files_options_and_overwrite(
        self,
        window_factory,
        p12_choice: CertificateChoice,
        p12_credentials: tuple[Path, str],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from PySide6.QtWidgets import QApplication

        from pdfsigner.gui.models import SignFileResult, SignOutcome

        app = QApplication.instance()
        window, _settings, errors = window_factory(dry_run=False)
        p12_path, password = p12_credentials
        window.cert_selector.set_certificates([p12_choice])
        first = _make_pdf(tmp_path / "first.pdf")
        second = _make_pdf(tmp_path / "second.pdf")
        existing = tmp_path / "first_signed.pdf"
        existing.write_bytes(b"keep previous output")
        window.add_files([str(first), str(second)])
        options = _patch_options_dialog(monkeypatch)

        conflict_calls: list[list[Path]] = []

        def fake_conflict(parent, paths):
            conflict_calls.append(list(paths))
            return ConflictChoice.SAVE_COPY, True

        monkeypatch.setattr("pdfsigner.gui.main_window.ConflictDialog.ask", fake_conflict)
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.ask_pin",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("no token PIN for P12")),
        )
        responses = iter(["wrong-password", password])
        password_calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            password_calls.append({"title": title, "error": error})
            return next(responses)

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        attempts: list[dict[str, object]] = []

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            attempts.append(
                {
                    "files": list(request.files),
                    "source": request.certificate_source,
                    "path": request.p12_path,
                    "password": request.p12_password,
                    "pin": request.pin,
                    "overwrite": request.overwrite,
                    "template": request.template,
                    "reason": request.reason,
                    "location": request.location,
                }
            )
            if len(attempts) == 1:
                raise CertificatePasswordError("Unable to decrypt PKCS#12 file")
            return SignOutcome(
                total=2,
                successful=2,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=first,
                        output_path=tmp_path / "first_signed (2).pdf",
                        verified=True,
                        trusted=True,
                        pades_level="B-B",
                    ),
                    SignFileResult(
                        success=True,
                        input_path=second,
                        output_path=tmp_path / "second_signed.pdf",
                        verified=True,
                        trusted=True,
                        pades_level="B-B",
                    ),
                ],
                dry_run=False,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)

        window.sign_files()
        assert _wait_until(
            app,
            lambda: len(attempts) == 2
            and not window._signing_active
            and _threads_idle(window)
            and window.file_list.get_status(first) == "signed",
        )

        assert len(conflict_calls) == 1
        assert conflict_calls[0] == [existing]
        assert len(password_calls) == 2
        assert password_calls[0]["error"] is None
        assert password_calls[1]["error"]
        assert "password" in str(password_calls[1]["error"]).lower()

        assert attempts[0]["files"] == [first, second]
        assert attempts[1]["files"] == [first, second]
        assert attempts[0]["source"] == "pkcs12"
        assert attempts[1]["source"] == "pkcs12"
        assert attempts[0]["password"] == "wrong-password"  # noqa: S105
        assert attempts[1]["password"] == password
        assert attempts[0]["pin"] == ""
        assert attempts[1]["pin"] == ""
        assert attempts[0]["overwrite"] is False
        assert attempts[1]["overwrite"] is False
        assert attempts[0]["template"] == options.template
        assert attempts[1]["template"] == options.template
        assert attempts[0]["reason"] == "Approval"
        assert attempts[1]["reason"] == "Approval"
        assert attempts[0]["location"] == "Buenos Aires"
        assert attempts[1]["location"] == "Buenos Aires"
        assert errors == []
        assert window.file_list.get_files() == [
            first,
            second,
            tmp_path / "first_signed (2).pdf",
            tmp_path / "second_signed.pdf",
        ]
        assert existing.read_bytes() == b"keep previous output"

    def test_p12_password_rejected_cancel_preserves_files(
        self,
        window_factory,
        p12_choice: CertificateChoice,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance()
        window, _settings, errors = window_factory(dry_run=False)
        window.cert_selector.set_certificates([p12_choice])
        pdf = _make_pdf(tmp_path / "cancel-retry.pdf")
        window.add_files([str(pdf)])
        _patch_options_dialog(monkeypatch)
        responses = iter(["wrong-password", None])
        password_calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            password_calls.append({"error": error})
            return next(responses)

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        attempts: list[object] = []

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            attempts.append(request)
            raise CertificatePasswordError("Unable to decrypt PKCS#12 file")

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)

        window.sign_files()
        assert _wait_until(
            app,
            lambda: len(password_calls) == 2
            and not window._signing_active
            and _threads_idle(window),
        )

        assert len(attempts) == 1
        assert password_calls[1]["error"]
        assert window.file_list.get_files() == [pdf]
        assert window.file_list.get_status(pdf) == "pending"
        assert "cancelled" in window.statusBar().currentMessage().lower()
        assert errors == []
        assert window.job_panel.status == "idle"


class TestCertificateSelectorRecentP12:
    def test_recent_picker_signals_removal_and_accessibility(self, qapp: object, tmp_path: Path):
        widget = CertificateSelectorWidget()
        try:
            profiles = [
                RecentPkcs12Profile(
                    path=tmp_path / "first.p12",
                    label="First Signer",
                    fingerprint="a" * 64,
                    serial="01",
                    mtime=123,
                    added_at=__import__("datetime").datetime.now(__import__("datetime").UTC),
                ),
                RecentPkcs12Profile(
                    path=tmp_path / "second.p12",
                    label="Second Signer",
                    fingerprint="b" * 64,
                    serial="02",
                    mtime=456,
                    added_at=__import__("datetime").datetime.now(__import__("datetime").UTC),
                ),
            ]
            assert widget.recent_container.isHidden() is True
            widget.set_recent_profiles(profiles)
            assert widget.recent_container.isHidden() is False
            assert widget.recent_combo.count() == 3
            assert widget.recent_combo.currentIndex() == 0
            assert widget.recent_combo.currentData() is None
            assert widget.recent_combo.accessibleName()
            assert widget.recent_combo.accessibleDescription()
            assert widget.recent_remove_button.accessibleName()
            assert widget.recent_remove_button.accessibleDescription()
            assert widget.recent_remove_button.isEnabled() is False
            assert "First Signer" in widget.recent_combo.itemText(1)

            requested: list[object] = []
            removed: list[object] = []
            widget.recent_requested.connect(lambda profile: requested.append(profile))
            widget.recent_remove_requested.connect(lambda profile: removed.append(profile))
            widget.recent_combo.setCurrentIndex(1)
            assert requested == [profiles[0]]
            assert widget.recent_remove_button.isEnabled() is True
            widget.recent_remove_button.click()
            assert removed == [profiles[0]]

            widget.set_recent_profiles([])
            assert widget.recent_container.isHidden() is True
            assert widget.recent_combo.count() == 0
        finally:
            widget.deleteLater()
            qapp.processEvents()


class TestMainWindowP12SessionAndRecent:
    def test_import_then_sign_reuses_pending_password_without_second_prompt(
        self,
        window_factory,
        p12_credentials: tuple[Path, str],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ):
        from PySide6.QtWidgets import QApplication

        from pdfsigner.gui.models import SignFileResult, SignOutcome

        app = QApplication.instance()
        window, _settings, errors = window_factory(dry_run=False)
        p12_path, password = p12_credentials
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QFileDialog.getOpenFileName",
            lambda *args, **kwargs: (str(p12_path), "PKCS#12 certificates (*.p12 *.pfx)"),
        )
        password_calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            password_calls.append({"title": title, "error": error})
            return password

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        window._import_p12_certificate()
        assert _wait_until(
            app,
            lambda: len(password_calls) == 1
            and not window._cert_loading
            and window.cert_selector.selected_certificate() is not None
            and _threads_idle(window),
        )
        cert = window.cert_selector.selected_certificate()
        assert cert is not None
        assert cert.source == "pkcs12"
        assert window._p12_session.password_for(cert) == password

        pdf = _make_pdf(tmp_path / "import-sign.pdf")
        window.add_files([str(pdf)])
        _patch_options_dialog(monkeypatch)
        captured: list[dict[str, object]] = []

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            captured.append(
                {
                    "path": request.p12_path,
                    "password": request.p12_password,
                    "pin": request.pin,
                    "source": request.certificate_source,
                }
            )
            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=tmp_path / "import-sign_signed.pdf",
                        verified=True,
                        trusted=True,
                        pades_level="B-B",
                    )
                ],
                dry_run=False,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        window.sign_files()
        assert _wait_until(
            app, lambda: captured and not window._signing_active and _threads_idle(window)
        )

        # One prompt total: the import password was transferred to signing.
        assert len(password_calls) == 1
        assert captured[0]["path"] == p12_path
        assert captured[0]["password"] == password
        assert captured[0]["pin"] == ""
        assert captured[0]["source"] == "pkcs12"
        # Default policy: no password reuse after the batch completes.
        assert window._p12_session.password_for(cert) is None
        assert window._p12_session.take_password(cert) is None
        assert errors == []

        # Signing again prompts again because the one-shot password was cleared.
        window.sign_files()
        assert _wait_until(
            app,
            lambda: len(captured) == 2 and not window._signing_active and _threads_idle(window),
        )
        assert len(password_calls) == 2
        assert window._p12_session.password_for(cert) is None

    def test_selection_change_cancel_and_shutdown_clear_session(
        self,
        window_factory,
        p12_credentials: tuple[Path, str],
        monkeypatch: pytest.MonkeyPatch,
    ):
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance()
        window, _settings, _errors = window_factory(dry_run=False)
        p12_path, password = p12_credentials
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QFileDialog.getOpenFileName",
            lambda *args, **kwargs: (str(p12_path), "PKCS#12 certificates (*.p12 *.pfx)"),
        )
        monkeypatch.setattr(
            PasswordDialog,
            "ask_password",
            staticmethod(lambda parent, **kwargs: password),
        )
        window._import_p12_certificate()
        assert _wait_until(
            app,
            lambda: not window._cert_loading
            and window.cert_selector.selected_certificate() is not None
            and _threads_idle(window),
        )
        cert = window.cert_selector.selected_certificate()
        assert cert is not None
        assert window._p12_session.password_for(cert) == password

        # Selection change / source switch to token clears PKCS#12 credentials.
        window.cert_selector.set_certificates(_token_certificates())
        assert window.cert_selector.selected_certificate().source == "token"
        assert window._p12_session.password_for(cert) is None
        assert len(window._p12_session) == 0

        # Re-import, then cancel/window shutdown clears the pending password.
        window.cert_selector.set_empty_state("No certificate")
        window._import_p12_certificate()
        assert _wait_until(
            app,
            lambda: not window._cert_loading
            and window.cert_selector.selected_certificate() is not None
            and _threads_idle(window),
        )
        cert = window.cert_selector.selected_certificate()
        assert cert is not None
        assert window._p12_session.password_for(cert) == password
        window._clear_pending_sign()
        assert window._p12_session.password_for(cert) is None

        window._import_p12_certificate()
        assert _wait_until(
            app,
            lambda: not window._cert_loading
            and window.cert_selector.selected_certificate() is not None
            and _threads_idle(window),
        )
        cert = window.cert_selector.selected_certificate()
        assert cert is not None
        assert window._p12_session.password_for(cert) == password
        window.close()
        assert window._p12_session.password_for(cert) is None
        assert len(window._p12_session) == 0

    def test_opt_in_password_cache_reuses_until_timeout(
        self,
        window_factory,
        p12_credentials: tuple[Path, str],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ):
        from PySide6.QtWidgets import QApplication

        from pdfsigner.gui.models import SignFileResult, SignOutcome

        app = QApplication.instance()
        window, _settings, _errors = window_factory(
            dry_run=False,
            settings_overrides={
                "p12_password_cache_enabled": True,
                "p12_password_cache_timeout_seconds": 60,
            },
        )
        p12_path, password = p12_credentials
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QFileDialog.getOpenFileName",
            lambda *args, **kwargs: (str(p12_path), "PKCS#12 certificates (*.p12 *.pfx)"),
        )
        password_calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            password_calls.append({"title": title})
            return password

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        window._import_p12_certificate()
        assert _wait_until(
            app,
            lambda: not window._cert_loading
            and window.cert_selector.selected_certificate() is not None
            and _threads_idle(window),
        )
        cert = window.cert_selector.selected_certificate()
        pdf = _make_pdf(tmp_path / "cache-sign.pdf")
        window.add_files([str(pdf)])
        _patch_options_dialog(monkeypatch)
        captured: list[object] = []

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            captured.append(request.p12_password)
            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=tmp_path / "cache-sign_signed.pdf",
                        verified=True,
                        trusted=True,
                        pades_level="B-B",
                    )
                ],
                dry_run=False,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        window.sign_files()
        assert _wait_until(app, lambda: len(captured) == 1 and not window._signing_active)
        assert len(password_calls) == 1
        assert window._p12_session.password_for(cert) == password
        assert window._p12_cache_timer.isActive() is True

        window.sign_files()
        assert _wait_until(app, lambda: len(captured) == 2 and not window._signing_active)
        assert len(password_calls) == 1
        assert window._p12_session.password_for(cert) == password

        # Expire through the session clock and timeout handler.
        window._p12_session._clock = lambda: 10**12
        window._on_p12_cache_timeout()
        assert window._p12_session.password_for(cert) is None

    def test_recent_profiles_no_autoselect_prompt_remove_and_stale_reset(
        self,
        window_factory,
        p12_credentials: tuple[Path, str],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ):
        from PySide6.QtWidgets import QApplication

        app = QApplication.instance()
        window, _settings, errors = window_factory(
            dry_run=False,
            settings_overrides={"remember_pkcs12_profiles": True},
        )
        p12_path, password = p12_credentials
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QFileDialog.getOpenFileName",
            lambda *args, **kwargs: (str(p12_path), "PKCS#12 certificates (*.p12 *.pfx)"),
        )
        password_calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            password_calls.append({"title": title, "error": error})
            return password

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        window._import_p12_certificate()
        assert _wait_until(
            app,
            lambda: not window._cert_loading
            and window.cert_selector.selected_certificate() is not None
            and _threads_idle(window),
        )
        from pdfsigner.gui.main_window import get_recent_pkcs12_store

        store = get_recent_pkcs12_store()
        profiles = store.profiles()
        assert len(profiles) == 1
        assert profiles[0].path == p12_path.resolve()
        assert profiles[0].label == "Test Signer"
        assert password not in store.path.read_text(encoding="utf-8")
        assert window.cert_selector.recent_container.isHidden() is False
        assert window.cert_selector.recent_combo.count() == 2

        # A fresh window with remembered profiles must not auto-select or prompt.
        profile_path = profiles[0]
        window2, _settings2, errors2 = window_factory(
            dry_run=False,
            settings_overrides={"remember_pkcs12_profiles": True},
        )
        # Point window2 at the same store file and refresh its picker.
        store2 = RecentPkcs12Store(path=store.path)
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.get_recent_pkcs12_store",
            lambda: store2,
        )
        window2._refresh_recent_p12_profiles()
        assert window2.cert_selector.selected_certificate() is None
        assert window2.cert_selector.recent_container.isHidden() is False
        assert window2.cert_selector.recent_combo.currentIndex() == 0
        assert len(password_calls) == 1
        assert errors2 == []

        # Choosing the recent profile prompts for the password and loads it.
        window2.cert_selector.recent_combo.setCurrentIndex(1)
        assert _wait_until(
            app,
            lambda: len(password_calls) == 2
            and not window2._cert_loading
            and window2.cert_selector.selected_certificate() is not None
            and _threads_idle(window2),
        )
        assert window2.cert_selector.selected_certificate().source == "pkcs12"
        assert (
            window2._p12_session.password_for(window2.cert_selector.selected_certificate())
            == password
        )

        # Removal deletes only the remembered entry, never the file.
        window2._on_recent_p12_remove_requested(profile_path)
        assert store2.profiles() == []
        assert window2.cert_selector.recent_container.isHidden() is True
        assert p12_path.is_file()
        assert errors == []

        # Changed file is reset instead of prompting with stale metadata.
        store2.add_profile(
            p12_path,
            label=profile_path.label,
            fingerprint=profile_path.fingerprint,
            serial=profile_path.serial,
            mtime=profile_path.mtime,
        )
        stale = store2.profiles()[0]
        original_bytes = p12_path.read_bytes()
        try:
            p12_path.write_bytes(original_bytes + b"changed")
            window2._on_recent_p12_requested(stale)
        finally:
            p12_path.write_bytes(original_bytes)
        assert store2.profiles() == []
        assert len(password_calls) == 2
        assert "missing or changed" in window2.statusBar().currentMessage().lower()
