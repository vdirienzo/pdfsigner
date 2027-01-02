"""Tests for the PDF password preflight flow in the Qt GUI."""

from __future__ import annotations

import copy
import threading
import time
from pathlib import Path
from unittest.mock import MagicMock

import fitz
import pytest
from loguru import logger
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QDialog, QMessageBox

from pdfsigner.config.settings import Settings
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.exceptions import CertificatePasswordError
from pdfsigner.gui import services, workers
from pdfsigner.gui.dialogs.password_dialog import PasswordDialog
from pdfsigner.gui.models import PdfInspection, SignFileResult, SignOutcome
from pdfsigner.gui.recent_files import RecentFilesStore
from pdfsigner.gui.signature_options import SignatureOptionsResult
from tests.fixtures.form_pdf import create_pdf_with_fields
from tests.fixtures.test_certificates import create_basic_pkcs12

pytestmark = pytest.mark.gui

PDF_SECRET = "pdf-secret"  # noqa: S105
OWNER_SECRET = "owner-secret"  # noqa: S105
WRONG_SECRET = "wrong-secret"  # noqa: S105


def _wait_until(qapp, predicate, timeout: float = 8.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        qapp.processEvents()
        if predicate():
            return True
        time.sleep(0.01)
    qapp.processEvents()
    return bool(predicate())


def _idle(window) -> bool:
    return (
        not window._signing_active
        and not window._preflight_active
        and not any(thread.isRunning() for thread in list(window._threads))
    )


def _make_pdf(path: Path, text: str = "PDF password test") -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=600)
        page.insert_text((72, 72), text)
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _make_encrypted_pdf(
    path: Path,
    *,
    user_pw: str = PDF_SECRET,
    owner_pw: str = OWNER_SECRET,
    permissions: int | None = None,
) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=600)
        page.insert_text((72, 72), "Encrypted PDF content")
        save_kwargs = {
            "encryption": fitz.PDF_ENCRYPT_AES_256,
            "owner_pw": owner_pw,
            "user_pw": user_pw,
        }
        if permissions is not None:
            save_kwargs["permissions"] = permissions
        doc.save(str(path), **save_kwargs)
    finally:
        doc.close()
    return path


def _make_encrypted_field_pdf(
    path: Path,
    *,
    field_name: str = "Sig1",
    user_pw: str = PDF_SECRET,
    owner_pw: str = OWNER_SECRET,
    permissions: StandardPermissions = StandardPermissions.ALLOW_FORM_FILLING,
) -> Path:
    return create_pdf_with_fields(
        path,
        [{"name": field_name, "page": 0, "rect": (72, 72, 272, 132)}],
        pages=1,
        user_password=user_pw,
        owner_password=owner_pw,
        permissions=permissions,
    )


def _token_certificates():
    from pdfsigner.gui.models import CertificateChoice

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
        )
    ]


def _options_result() -> SignatureOptionsResult:
    return SignatureOptionsResult(
        appearance=SignatureAppearance(visible=False),
        template="",
        metadata={"reason": "", "location": "", "contact_info": ""},
    )


@pytest.fixture
def window_factory(qapp, tmp_path, monkeypatch):
    created: list[object] = []

    def _create():
        nss_dir = tmp_path / f".nss-{len(created)}"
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
            lambda **kwargs: _token_certificates(),
        )
        store = RecentFilesStore(path=tmp_path / f"recent-{len(created)}.json")
        monkeypatch.setattr("pdfsigner.gui.main_window.get_recent_files_store", lambda: store)
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.QMessageBox.critical",
            lambda *args, **kwargs: QMessageBox.StandardButton.Ok,
        )
        from pdfsigner.gui.main_window import MainWindow

        window = MainWindow()
        created.append(window)
        assert _wait_until(
            qapp,
            lambda: not window._cert_loading
            and window.cert_selector.selected_certificate() is not None,
        )
        # Exercise real preflight password/permission handling after the
        # simulated certificate has been loaded.
        settings.dry_run = False
        return window, qapp, settings

    yield _create
    for window in created:
        window.close()
        window.deleteLater()
    qapp.processEvents()


@pytest.fixture
def patch_options(monkeypatch):
    events: list[str] = []
    options_calls: list[dict[str, object]] = []

    def _install(dialog_events: list[str] | None = None):
        target_events = dialog_events if dialog_events is not None else events

        class FakeOptionsDialog:
            def __init__(self, *args, **kwargs):
                options_calls.append(dict(kwargs))
                target_events.append("options")

            def exec(self):
                return QDialog.DialogCode.Accepted

            def get_result(self):
                return _options_result()

        monkeypatch.setattr(
            "pdfsigner.gui.main_window.SignatureOptionsDialog",
            FakeOptionsDialog,
        )
        return options_calls

    return _install


def _install_fake_signer(monkeypatch, events=None, *, fail_first_p12=False):
    events = events if events is not None else []
    requests: list[object] = []

    def fake_sign(request, *, progress_callback=None, cancel_event=None):
        events.append("sign")
        snapshot = copy.copy(request)
        snapshot.pdf_passwords = type(request.pdf_passwords)(request.pdf_passwords)
        requests.append(snapshot)
        if fail_first_p12 and len(requests) == 1:
            raise CertificatePasswordError("Unable to decrypt PKCS#12 file")
        results = []
        for path in request.files:
            output = path.with_name(f"{path.stem}_signed.pdf")
            output.write_bytes(b"")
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
            total=len(request.files),
            successful=len(request.files),
            failed=0,
            results=results,
            dry_run=request.dry_run,
        )

    monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
    return requests


class TestPdfInspectWorker:
    def test_classifies_files_and_clears_passwords(self, qapp, tmp_path):
        plain = _make_pdf(tmp_path / "plain.pdf")
        encrypted = _make_encrypted_pdf(tmp_path / "encrypted.pdf")
        restricted = _make_encrypted_pdf(
            tmp_path / "restricted.pdf",
            permissions=int(fitz.PDF_PERM_PRINT),
        )
        password_map = {encrypted: PDF_SECRET, restricted: PDF_SECRET}
        worker = workers.PdfInspectWorker(
            [plain, encrypted, restricted],
            password_map,
        )
        finished = QSignalSpy(worker.finished)
        failed = QSignalSpy(worker.failed)

        worker.run()

        assert failed.count() == 0
        assert finished.count() == 1
        results = finished.at(0)[0]
        assert [item.state for item in results] == ["ok", "ok", "owner_required"]
        assert all(isinstance(item, PdfInspection) for item in results)
        assert results[0].encrypted is False
        assert results[1].encrypted is True
        assert results[2].state == "owner_required"
        assert worker._passwords == {}

    def test_wrong_and_missing_passwords_are_distinguished(self, qapp, tmp_path):
        encrypted = _make_encrypted_pdf(tmp_path / "locked.pdf")
        missing = workers.PdfInspectWorker([encrypted], {})
        missing_finished = QSignalSpy(missing.finished)
        missing.run()
        assert missing_finished.at(0)[0][0].state == "password_required"

        wrong = workers.PdfInspectWorker([encrypted], {encrypted: WRONG_SECRET})
        wrong_finished = QSignalSpy(wrong.finished)
        wrong.run()
        assert wrong_finished.at(0)[0][0].state == "password_incorrect"

    def test_form_fill_only_existing_vs_new_field_permissions(self, qapp, tmp_path):
        form_fill = _make_encrypted_field_pdf(tmp_path / "form_fill.pdf")

        existing = workers.PdfInspectWorker(
            [form_fill],
            {form_fill: PDF_SECRET},
            create_new_field=False,
        )
        existing_finished = QSignalSpy(existing.finished)
        existing.run()
        result = existing_finished.at(0)[0][0]
        assert result.state == "ok"
        assert result.can_fill_existing_field is True
        assert result.can_create_new_field is False

        new_field = workers.PdfInspectWorker(
            [form_fill],
            {form_fill: PDF_SECRET},
            create_new_field=True,
        )
        new_field_finished = QSignalSpy(new_field.finished)
        new_field.run()
        assert new_field_finished.at(0)[0][0].state == "owner_required"


class TestPdfPasswordPreflightFlow:
    def test_preflight_prompts_before_options_and_passes_cached_password(
        self, window_factory, patch_options, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_pdf(tmp_path / "secret.pdf")
        window.add_files([str(pdf)])
        events: list[str] = []
        options_calls = patch_options(events)
        requests = _install_fake_signer(monkeypatch, events)
        prompt_calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            events.append("password")
            prompt_calls.append(
                {
                    "title": title,
                    "message": message,
                    "placeholder": placeholder,
                    "error": error,
                }
            )
            return PDF_SECRET

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        messages: list[str] = []
        sink_id = logger.add(lambda message: messages.append(str(message)), level="DEBUG")
        try:
            window.sign_files()
            assert _wait_until(
                qapp,
                lambda: window.file_list.get_status(pdf) == "signed" and _idle(window),
            )
        finally:
            logger.remove(sink_id)

        assert events == ["password", "options", "sign"]
        assert len(prompt_calls) == 1
        assert prompt_calls[0]["title"] == "PDF Password Required"
        assert pdf.name in str(prompt_calls[0]["message"])
        assert prompt_calls[0]["placeholder"] == "PDF password"
        assert prompt_calls[0]["error"] is None
        expected = {pdf.resolve(): PDF_SECRET}
        assert options_calls[0]["pdf_passwords"] == expected
        assert len(requests) == 1
        request = requests[0]
        assert request.files == [pdf]
        assert request.pdf_passwords == expected
        assert PDF_SECRET not in repr(request)
        assert PDF_SECRET not in repr(request.pdf_passwords)
        assert all(PDF_SECRET not in message for message in messages)
        assert window._pdf_passwords == {}
        assert window._preflight_failed == {}
        assert window._preflight_active is False
        assert window.job_panel.status == "done"

    def test_empty_user_password_does_not_prompt(
        self, window_factory, patch_options, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_pdf(tmp_path / "empty-user.pdf", user_pw="")

        def fail_prompt(*args, **kwargs):
            raise AssertionError("empty user password must not prompt")

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fail_prompt))
        patch_options([])
        requests = _install_fake_signer(monkeypatch)
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        window.add_files([str(pdf)])
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: window.file_list.get_status(pdf) == "signed" and _idle(window),
        )
        assert len(requests) == 1
        assert requests[0].files == [pdf]
        assert requests[0].pdf_passwords == {}
        assert window._pdf_passwords == {}

    def test_wrong_password_retries_with_inline_error_then_caches(
        self, window_factory, patch_options, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_pdf(tmp_path / "retry.pdf")
        window.add_files([str(pdf)])
        patch_options([])
        requests = _install_fake_signer(monkeypatch)
        responses = iter([WRONG_SECRET, PDF_SECRET])
        calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            calls.append({"title": title, "message": message, "error": error})
            return next(responses)

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: window.file_list.get_status(pdf) == "signed" and _idle(window),
        )

        assert len(calls) == 2
        assert calls[0]["error"] is None
        assert calls[1]["error"]
        assert "incorrect" in str(calls[1]["error"]).lower()
        assert "password" in str(calls[1]["error"]).lower()
        assert pdf.name in str(calls[0]["message"])
        assert requests[0].pdf_passwords == {pdf.resolve(): PDF_SECRET}
        assert window._pdf_passwords == {}

    def test_cancel_password_marks_file_failed_and_continues_batch(
        self, window_factory, patch_options, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        plain = _make_pdf(tmp_path / "plain.pdf")
        locked = _make_encrypted_pdf(tmp_path / "locked.pdf")
        window.add_files([str(plain), str(locked)])
        options_calls = patch_options([])
        requests = _install_fake_signer(monkeypatch)
        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(lambda *a, **k: None))
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")

        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: window.file_list.get_status(plain) == "signed"
            and window.file_list.get_status(locked) == "error"
            and _idle(window),
        )

        assert len(requests) == 1
        assert requests[0].files == [plain]
        assert requests[0].pdf_passwords == {}
        assert options_calls[0]["pdf_passwords"] == {}
        assert window.file_list.get_message(locked) == "Password required"
        assert "1 failed" in window.job_panel.message_label.text()
        assert "Signed 1 of 2" in window.job_panel.message_label.text()
        assert not (tmp_path / "locked_signed.pdf").exists()
        assert window._pdf_passwords == {}
        assert window._preflight_failed == {}

    def test_owner_password_retry_for_restricted_permissions(
        self, window_factory, patch_options, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_pdf(
            tmp_path / "restricted.pdf",
            permissions=int(fitz.PDF_PERM_PRINT),
        )
        window.add_files([str(pdf)])
        options_calls = patch_options([])
        requests = _install_fake_signer(monkeypatch)
        responses = iter([PDF_SECRET, OWNER_SECRET])
        calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            calls.append(
                {
                    "title": title,
                    "message": message,
                    "placeholder": placeholder,
                    "error": error,
                }
            )
            return next(responses)

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: window.file_list.get_status(pdf) == "signed" and _idle(window),
        )

        assert len(calls) == 2
        assert calls[0]["title"] == "PDF Password Required"
        assert calls[0]["error"] is None
        assert calls[1]["title"] == "Owner Password Required"
        assert calls[1]["placeholder"] == "Owner password"
        assert calls[1]["error"]
        assert "owner password" in str(calls[1]["error"]).lower()
        assert requests[0].pdf_passwords == {pdf.resolve(): OWNER_SECRET}
        assert options_calls[0]["pdf_passwords"] == {pdf.resolve(): OWNER_SECRET}
        assert window._pdf_passwords == {}

    def test_pdf_and_p12_passwords_coexist_and_p12_retry_preserves_pdf_password(
        self, window_factory, patch_options, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        p12_path, p12_password = create_basic_pkcs12(tmp_path / "signer.p12")
        p12_choice = services.load_certificates(
            dry_run=False,
            p12_path=p12_path,
            p12_password=p12_password,
        )[0]
        window.cert_selector.set_certificates([p12_choice])
        pdf = _make_encrypted_pdf(tmp_path / "encrypted.pdf")
        window.add_files([str(pdf)])
        events: list[str] = []
        options_calls = patch_options(events)
        requests = _install_fake_signer(monkeypatch, events, fail_first_p12=True)
        p12_responses = iter(["wrong-p12", p12_password])
        calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            calls.append(
                {
                    "title": title,
                    "message": message,
                    "placeholder": placeholder,
                    "error": error,
                }
            )
            if title == "PDF Password Required":
                events.append("pdf-prompt")
                return PDF_SECRET
            assert title == "PKCS#12 Password"
            events.append("p12-prompt")
            return next(p12_responses)

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.ask_pin",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("P12 must not ask PIN")),
        )
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: window.file_list.get_status(pdf) == "signed" and _idle(window),
        )

        assert events == [
            "pdf-prompt",
            "options",
            "p12-prompt",
            "sign",
            "p12-prompt",
            "sign",
        ]
        assert [call["title"] for call in calls] == [
            "PDF Password Required",
            "PKCS#12 Password",
            "PKCS#12 Password",
        ]
        assert calls[0]["error"] is None
        assert calls[1]["error"] is None
        assert calls[2]["error"]
        assert "password" in str(calls[2]["error"]).lower()
        assert options_calls[0]["pdf_passwords"] == {pdf.resolve(): PDF_SECRET}
        assert len(requests) == 2
        for request in requests:
            assert request.pdf_passwords == {pdf.resolve(): PDF_SECRET}
            assert request.certificate_source == "pkcs12"
            assert request.pin == ""
        assert requests[0].p12_password == "wrong-p12"  # noqa: S105
        assert requests[1].p12_password == p12_password
        assert window._pdf_passwords == {}
        assert window._preflight_failed == {}

    def test_owner_retry_keeps_owner_wording_after_wrong_owner_password(
        self, window_factory, patch_options, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_pdf(
            tmp_path / "restricted-retry.pdf",
            permissions=int(fitz.PDF_PERM_PRINT),
        )
        window.add_files([str(pdf)])
        patch_options([])
        requests = _install_fake_signer(monkeypatch)
        responses = iter([PDF_SECRET, "wrong-owner", OWNER_SECRET])
        calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            calls.append(
                {
                    "title": title,
                    "message": message,
                    "placeholder": placeholder,
                    "error": error,
                }
            )
            return next(responses)

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: window.file_list.get_status(pdf) == "signed" and _idle(window),
        )

        assert [call["title"] for call in calls] == [
            "PDF Password Required",
            "Owner Password Required",
            "Owner Password Required",
        ]
        assert calls[0]["error"] is None
        assert calls[1]["error"]
        assert "owner password" in str(calls[1]["error"]).lower()
        assert "owner password" in str(calls[2]["message"]).lower()
        assert "incorrect" in str(calls[2]["error"]).lower()
        assert requests[0].pdf_passwords == {pdf.resolve(): OWNER_SECRET}

    def test_empty_user_restricted_pdf_prompts_owner_with_clear_wording(
        self, window_factory, patch_options, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_pdf(
            tmp_path / "empty-restricted.pdf",
            user_pw="",
            permissions=int(fitz.PDF_PERM_PRINT),
        )
        window.add_files([str(pdf)])
        patch_options([])
        requests = _install_fake_signer(monkeypatch)
        calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            calls.append(
                {
                    "title": title,
                    "message": message,
                    "placeholder": placeholder,
                    "error": error,
                }
            )
            return OWNER_SECRET

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: window.file_list.get_status(pdf) == "signed" and _idle(window),
        )

        assert len(calls) == 1
        assert calls[0]["title"] == "Owner Password Required"
        assert "opens without a password" in str(calls[0]["message"]).lower()
        assert "owner password" in str(calls[0]["message"]).lower()
        assert calls[0]["error"] is None
        assert requests[0].pdf_passwords == {pdf.resolve(): OWNER_SECRET}

    def test_all_files_cancelled_preflight_counts_failed_once(
        self, window_factory, patch_options, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_pdf(tmp_path / "only.pdf")
        window.add_files([str(pdf)])
        patch_options([])
        requests = _install_fake_signer(monkeypatch)
        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(lambda *a, **k: None))
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")

        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: window.file_list.get_status(pdf) == "error" and _idle(window),
        )

        assert requests == []
        assert window.file_list.get_message(pdf) == "Password required"
        assert window.job_panel.message_label.text() == "Signed 0 of 1 file(s); 1 failed"
        assert window.job_panel.status == "failed"
        assert window._pdf_passwords == {}
        assert window._preflight_failed == {}

    def test_aborted_certificate_load_clears_pending_and_pdf_passwords(
        self, window_factory, tmp_path
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_pdf(tmp_path / "aborted.pdf")
        window.cert_selector.set_certificates([])
        window._pending_sign = (_options_result(), "2468")
        window._pending_p12_sign = None
        window._session_pin = "2468"
        window._pdf_passwords[pdf.resolve()] = PDF_SECRET
        window._preflight_failed[pdf.resolve()] = "Password required"
        window._active_preflight_failed[pdf] = "Password required"

        window._on_certificates_loaded([])

        assert window._pending_sign is None
        assert window._session_pin is None
        assert window._pdf_passwords == {}
        assert window._preflight_failed == {}
        assert window._active_preflight_failed == {}
        assert "cancelled" in window.statusBar().currentMessage().lower()

    def test_options_cancel_and_clear_close_forget_cached_passwords(
        self, window_factory, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_pdf(tmp_path / "cancel.pdf")
        window.add_files([str(pdf)])
        sign_calls: list[object] = []

        class RejectOptionsDialog:
            def __init__(self, *args, **kwargs):
                pass

            def exec(self):
                return QDialog.DialogCode.Rejected

        monkeypatch.setattr(
            "pdfsigner.gui.main_window.SignatureOptionsDialog",
            RejectOptionsDialog,
        )
        monkeypatch.setattr(
            PasswordDialog,
            "ask_password",
            staticmethod(lambda *a, **k: PDF_SECRET),
        )
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        monkeypatch.setattr(
            "pdfsigner.gui.workers.sign_files",
            lambda *a, **k: sign_calls.append(a),
        )
        window.sign_files()
        assert _wait_until(qapp, lambda: _idle(window))
        assert sign_calls == []
        assert window._pdf_passwords == {}
        assert window._preflight_failed == {}

        window._pdf_passwords[pdf.resolve()] = PDF_SECRET
        assert PDF_SECRET not in repr(window._pdf_passwords)
        window._preflight_failed[pdf.resolve()] = "Password required"
        window._active_preflight_failed[pdf] = "Password required"
        window.clear_files()
        assert window._pdf_passwords == {}
        assert window._preflight_failed == {}
        assert window._active_preflight_failed == {}

        window._pdf_passwords[pdf.resolve()] = PDF_SECRET
        window.close()
        assert window._pdf_passwords == {}

    def test_cache_and_failures_are_cleared_on_close_event_without_signing(
        self, window_factory, tmp_path
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_pdf(tmp_path / "close.pdf")
        window._pdf_passwords[pdf.resolve()] = PDF_SECRET
        window._preflight_failed[pdf.resolve()] = "Password required"
        window.close()
        assert window._pdf_passwords == {}
        assert window._preflight_failed == {}

    def test_preflight_inspection_runs_off_gui_thread(
        self, window_factory, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_pdf(tmp_path / "plain.pdf")
        window.add_files([str(pdf)])
        main_thread = threading.get_ident()
        seen_threads: list[int] = []
        original_inspect = services.inspect_pdf

        def tracking_inspect(path, password=None, **kwargs):
            seen_threads.append(threading.get_ident())
            return original_inspect(path, password, **kwargs)

        monkeypatch.setattr(services, "inspect_pdf", tracking_inspect)

        class RejectOptionsDialog:
            def __init__(self, *args, **kwargs):
                pass

            def exec(self):
                return QDialog.DialogCode.Rejected

        monkeypatch.setattr(
            "pdfsigner.gui.main_window.SignatureOptionsDialog",
            RejectOptionsDialog,
        )
        window.sign_files()
        assert _wait_until(qapp, lambda: _idle(window))
        assert seen_threads
        assert all(thread_id != main_thread for thread_id in seen_threads)

    def test_form_fill_only_existing_field_signs_with_user_password(
        self, window_factory, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_field_pdf(tmp_path / "form_fill_only.pdf")
        window.add_files([str(pdf)])
        options_calls: list[dict[str, object]] = []
        options = SignatureOptionsResult(
            appearance=SignatureAppearance(visible=False),
            template="",
            metadata={"reason": "", "location": "", "contact_info": ""},
            field_name="Sig1",
        )

        class FakeOptionsDialog:
            def __init__(self, *args, **kwargs):
                options_calls.append(dict(kwargs))

            def exec(self):
                return QDialog.DialogCode.Accepted

            def get_result(self):
                return options

        monkeypatch.setattr("pdfsigner.gui.main_window.SignatureOptionsDialog", FakeOptionsDialog)
        requests = _install_fake_signer(monkeypatch)
        calls: list[str] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            calls.append(title)
            return PDF_SECRET

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: window.file_list.get_status(pdf) == "signed" and _idle(window),
        )

        assert calls == ["PDF Password Required"]
        assert len(requests) == 1
        assert requests[0].field_name == "Sig1"
        assert requests[0].pdf_passwords == {pdf.resolve(): PDF_SECRET}
        assert options_calls[0]["pdf_passwords"] == {pdf.resolve(): PDF_SECRET}

    def test_form_fill_only_new_field_prompts_owner_password(
        self, window_factory, patch_options, tmp_path, monkeypatch, qapp
    ):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_field_pdf(tmp_path / "form_fill_new_field.pdf")
        window.add_files([str(pdf)])
        patch_options([])
        requests = _install_fake_signer(monkeypatch)
        # Enter the form-fill-only user password again at the owner prompt;
        # re-inspection must still require generic modification/owner auth.
        responses = iter([PDF_SECRET, PDF_SECRET, OWNER_SECRET])
        calls: list[dict[str, object]] = []

        def fake_ask_password(parent, *, title, message, placeholder="", error=None):
            calls.append({"title": title, "error": error})
            return next(responses)

        monkeypatch.setattr(PasswordDialog, "ask_password", staticmethod(fake_ask_password))
        monkeypatch.setattr("pdfsigner.gui.main_window.ask_pin", lambda *a, **k: "1234")
        window.sign_files()
        assert _wait_until(
            qapp,
            lambda: window.file_list.get_status(pdf) == "signed" and _idle(window),
        )

        assert [call["title"] for call in calls] == [
            "PDF Password Required",
            "Owner Password Required",
            "Owner Password Required",
        ]
        assert calls[1]["error"] is None
        assert calls[2]["error"]
        assert "does not allow signing" in str(calls[2]["error"]).lower()
        assert len(requests) == 1
        assert requests[0].field_name is None
        assert requests[0].pdf_passwords == {pdf.resolve(): OWNER_SECRET}

    def test_cancel_signing_clears_pdf_password_cache(self, window_factory, tmp_path):
        window, _qapp, _settings = window_factory()
        pdf = _make_encrypted_pdf(tmp_path / "cancel.pdf")
        window._pdf_passwords[pdf.resolve()] = PDF_SECRET
        window._preflight_failed[pdf.resolve()] = "Password required"
        fake_worker = MagicMock()
        window._sign_worker = fake_worker
        try:
            window._on_cancel_signing()
        finally:
            window._sign_worker = None
        fake_worker.cancel.assert_called_once()
        assert window._pdf_passwords == {}
        assert window._preflight_failed == {}
