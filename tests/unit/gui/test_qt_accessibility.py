"""Cross-cutting accessibility and UI hygiene audit for the PySide6 GUI.

Builds the real main window and every primary dialog offscreen and checks
that visible interactive controls expose an accessible name, text or buddy
label, that icon-only buttons are named, that the removed ``Delete`` shortcut
is gone from actions/help/shortcuts, that static source avoids emoji,
inline styles and hard-coded colors, and that basic keyboard flows work.
"""

from __future__ import annotations

import re
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QTest
from PySide6.QtWidgets import (
    QAbstractButton,
    QAbstractSpinBox,
    QCheckBox,
    QComboBox,
    QDialog,
    QDoubleSpinBox,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QRadioButton,
    QSpinBox,
    QTextEdit,
    QToolButton,
    QWidget,
)

from pdfsigner.config.settings import Settings
from pdfsigner.core.certificate.trust_store import TrustStore
from pdfsigner.core.validator.validator_types import (
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.gui import theme
from pdfsigner.gui.dialogs import settings_dialog as settings_mod
from pdfsigner.gui.dialogs.about_dialog import AboutDialog
from pdfsigner.gui.dialogs.certificate_details_dialog import CertificateDetailsDialog
from pdfsigner.gui.dialogs.export_report_dialog import ExportReportDialog
from pdfsigner.gui.dialogs.help_dialog import HelpDialog, help_html
from pdfsigner.gui.dialogs.nss_wizard import NSSSetupWizard
from pdfsigner.gui.dialogs.password_dialog import PasswordDialog
from pdfsigner.gui.dialogs.pin_dialog import PinDialog
from pdfsigner.gui.dialogs.position_preview_dialog import PositionPreviewDialog
from pdfsigner.gui.dialogs.progress_dialog import ProgressDialog
from pdfsigner.gui.dialogs.shortcuts_dialog import ShortcutsDialog, shortcut_groups
from pdfsigner.gui.dialogs.signature_options_dialog import SignatureOptionsDialog
from pdfsigner.gui.dialogs.template_editor_dialog import TemplateEditorDialog
from pdfsigner.gui.dialogs.trust_issuer_dialog import TrustIssuerDialog
from pdfsigner.gui.dialogs.validation_dialog import ValidationDialog
from pdfsigner.gui.models import CertificateChoice, SignFileResult, SignOutcome
from pdfsigner.gui.recent_files import RecentFilesStore

pytestmark = pytest.mark.gui

GUI_DIR = Path(theme.__file__).resolve().parent
EMOJI_PATTERN = re.compile(r"[\u2600-\u27BF\u2B00-\u2BFF\U0001F000-\U0001FAFF]")
HEX_COLOR_PATTERN = re.compile(r"#[0-9A-Fa-f]{6}\b")

INTERACTIVE_TYPES = (
    QPushButton,
    QToolButton,
    QComboBox,
    QLineEdit,
    QCheckBox,
    QRadioButton,
    QSpinBox,
    QDoubleSpinBox,
    QPlainTextEdit,
    QTextEdit,
)

# UI source files allowed to carry literal colors.
HEX_ALLOWED_FILES = {
    "theme.py",
    "icons.py",
    "template_editor_dialog.py",  # template PDF colors are user content
}


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _pump(qapp, duration: float = 0.02) -> None:
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.002)
    qapp.processEvents()


def _wait_until(qapp, predicate, timeout: float = 4.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        qapp.processEvents()
        if predicate():
            return True
        time.sleep(0.005)
    qapp.processEvents()
    return bool(predicate())


def _make_pdf(path: Path, pages: int = 1) -> Path:
    doc = fitz.open()
    try:
        for index in range(pages):
            page = doc.new_page(width=400, height=600)
            page.insert_text((72, 72), f"PDFSigner accessibility test {index + 1}")
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _fake_certificates() -> list[CertificateChoice]:
    return [
        CertificateChoice(
            label="Test Signer",
            display_name="Test Signer",
            subject="CN=Test Signer,O=PDFSigner Tests",
            issuer="CN=Test CA,O=PDFSigner Tests",
            serial_number="ABC123",
            not_before="2024-01-01T00:00:00+00:00",
            not_after="2032-01-01T00:00:00+00:00",
            pkcs11_id=b"TEST-CERT-ID",
            days_until_expiry=365,
        )
    ]


def _isolated_settings(**overrides):
    values = settings_mod._default_settings_values()
    values.update(overrides)
    return Settings(**values)


@pytest.fixture(scope="module")
def cert_der() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Tests"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Accessibility Signer"),
        ]
    )
    now = datetime(2025, 1, 1, tzinfo=UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(0x1234567890ABCDEF)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


@pytest.fixture
def window_env(qapp, tmp_path, monkeypatch):
    """Isolated dry-run settings and worker fakes for MainWindow."""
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
    return settings, qapp


def _buddy_label(widget, dialog) -> bool:
    for label in dialog.findChildren(QLabel):
        if label.buddy() is widget and label.text().strip():
            return True
    return False


def _parent_named(control, widget) -> bool:
    """True when a Qt-internal child lives under a named spinbox/combo."""
    parent = control.parentWidget()
    if isinstance(parent, (QAbstractSpinBox, QComboBox)) and parent.accessibleName().strip():
        return True
    # Also tolerate one level of internal container widget.
    grand = parent.parentWidget() if parent is not None else None
    return bool(isinstance(grand, (QAbstractSpinBox, QComboBox)) and grand.accessibleName().strip())


def _is_icon_only(button: QAbstractButton) -> bool:
    has_icon = not button.icon().isNull()
    if not has_icon:
        return False
    if isinstance(button, QToolButton):
        style = button.toolButtonStyle()
        if style == Qt.ToolButtonStyle.ToolButtonIconOnly:
            return True
        if style in (
            Qt.ToolButtonStyle.ToolButtonTextBesideIcon,
            Qt.ToolButtonStyle.ToolButtonTextUnderIcon,
            Qt.ToolButtonStyle.ToolButtonTextOnly,
        ):
            return not button.text().strip()
    return not button.text().strip()


def _allowed_by_name(control) -> bool:
    if control.accessibleName().strip():
        return True
    if isinstance(control, QAbstractButton) and not _is_icon_only(control):
        if control.text().strip():
            return True
    if isinstance(control, QComboBox) and control.currentText().strip():
        return True
    return False


def _control_label(control, dialog) -> str:
    text = getattr(control, "text", lambda: "")()
    return f"{type(control).__name__}(objectName={control.objectName()!r}, text={text!r})"


def collect_accessibility_failures(dialog) -> list[str]:
    """Return human-readable failures for visible interactive controls."""
    dialog.show()
    QTest.qWait(10)
    failures: list[str] = []
    for control in dialog.findChildren(QWidget):
        if not isinstance(control, INTERACTIVE_TYPES):
            continue
        if not control.isVisible():
            continue
        if control.objectName().startswith("qt_"):
            continue
        label = _control_label(control, dialog)
        if isinstance(control, QAbstractButton) and _is_icon_only(control):
            if not control.accessibleName().strip():
                failures.append(f"{label}: icon-only button without accessibleName")
            continue
        if _allowed_by_name(control):
            continue
        if _buddy_label(control, dialog):
            continue
        if _parent_named(control, dialog):
            continue
        failures.append(f"{label}: missing accessibleName/text/buddy label")
    return failures


def assert_accessible(dialog, name: str) -> None:
    failures = collect_accessibility_failures(dialog)
    assert failures == [], f"{name} accessibility failures:\n" + "\n".join(failures)


def _cleanup(qapp, *widgets) -> None:
    for widget in widgets:
        try:
            widget.hide()
            widget.close()
            widget.deleteLater()
        except RuntimeError:
            pass
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    qapp.processEvents()


# ---------------------------------------------------------------------------
# 1. Per-dialog accessibility audits
# ---------------------------------------------------------------------------


def test_main_window_controls_accessible(window_env, tmp_path, qapp):
    from pdfsigner.gui.main_window import MainWindow

    pdf_one = _make_pdf(tmp_path / "contract.pdf")
    pdf_two = _make_pdf(tmp_path / "invoice.pdf")
    window = MainWindow(initial_files=[str(pdf_one), str(pdf_two)])
    try:
        _wait_until(
            qapp,
            lambda: not window._cert_loading
            and window.cert_selector.selected_certificate() is not None,
        )
        assert_accessible(window, "MainWindow")
    finally:
        _cleanup(qapp, window)


def test_info_dialogs_controls_accessible(qapp):
    for cls in (AboutDialog, HelpDialog, ShortcutsDialog):
        dialog = cls()
        try:
            assert_accessible(dialog, cls.__name__)
        finally:
            _cleanup(qapp, dialog)


def test_settings_dialog_all_pages_accessible(qapp, monkeypatch, tmp_path):
    monkeypatch.setattr(settings_mod, "get_settings", lambda: _isolated_settings())
    monkeypatch.setattr(settings_mod, "apply_theme", lambda app, theme_name: None)
    dialog = settings_mod.SettingsDialog(config_path=tmp_path / "missing_config.toml")
    try:
        assert_accessible(dialog, "SettingsDialog(General)")
        for row in range(dialog.nav_list.count()):
            dialog.nav_list.setCurrentRow(row)
            _pump(qapp)
            page_name = dialog.nav_list.item(row).text()
            assert_accessible(dialog, f"SettingsDialog({page_name})")
    finally:
        _cleanup(qapp, dialog)


def test_pin_dialogs_accessible(qapp):
    for dry_run in (False, True):
        dialog = PinDialog(dry_run=dry_run, attempts_remaining=3)
        try:
            assert_accessible(dialog, f"PinDialog(dry_run={dry_run})")
        finally:
            _cleanup(qapp, dialog)

    plain = PinDialog()
    try:
        assert_accessible(plain, "PinDialog(default)")
    finally:
        _cleanup(qapp, plain)


def test_conflict_dialog_accessible(qapp, tmp_path):
    from pdfsigner.gui.dialogs.conflict_dialog import ConflictDialog

    dialog = ConflictDialog(paths=[tmp_path / "a_signed.pdf", tmp_path / "b_signed.pdf"])
    try:
        assert_accessible(dialog, "ConflictDialog")
    finally:
        _cleanup(qapp, dialog)


def test_password_dialog_accessible(qapp):
    dialog = PasswordDialog(
        title="PKCS#12 Password",
        message="Enter the password for signer.p12:",
        placeholder="PKCS#12 password",
        error="Incorrect password",
    )
    try:
        assert_accessible(dialog, "PasswordDialog")
    finally:
        _cleanup(qapp, dialog)


def test_signature_options_dialogs_accessible(qapp, tmp_path):
    settings = SimpleNamespace(
        signature_template="default",
        default_signature_reason="",
        default_signature_location="",
        default_signature_contact="",
    )
    pdf = _make_pdf(tmp_path / "options.pdf")
    for label, preview_files in (("no-preview", None), ("with-preview", [pdf])):
        dialog = SignatureOptionsDialog(settings=settings, preview_files=preview_files)
        try:
            if preview_files is not None:
                dialog.preview_panel.refresh_now()
            assert_accessible(dialog, f"SignatureOptionsDialog({label})")
        finally:
            _cleanup(qapp, dialog)


def test_position_preview_dialog_accessible(qapp, tmp_path):
    pdf = _make_pdf(tmp_path / "placement.pdf", pages=2)
    dialog = PositionPreviewDialog(
        pdf_path=pdf,
        page_spec="last",
        template_name="default",
        width_mm=50.0,
        height_mm=20.0,
    )
    try:
        assert_accessible(dialog, "PositionPreviewDialog")
        # Let the background preview tasks finish before teardown.
        _wait_until(qapp, lambda: not dialog._tasks and dialog._state != "loading")
    finally:
        dialog.close()
        dialog.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        qapp.processEvents()


def test_template_editor_dialog_accessible(qapp):
    dialog = TemplateEditorDialog()
    try:
        assert_accessible(dialog, "TemplateEditorDialog")
    finally:
        _cleanup(qapp, dialog)


def _signature_info(**overrides) -> SignatureInfo:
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
        "trusted": True,
        "integrity_ok": True,
        "timestamp_trusted": True,
    }
    defaults.update(overrides)
    return SignatureInfo(**defaults)


def test_validation_dialog_states_accessible(qapp):
    error_result = ValidationResult(
        file_path=Path("/documents/broken.pdf"),
        is_signed=False,
        signature_count=0,
        all_valid=False,
        signatures=[],
        error="Corrupt PDF structure",
    )
    unsigned_result = ValidationResult(
        file_path=Path("/documents/unsigned.pdf"),
        is_signed=False,
        signature_count=0,
        all_valid=False,
        signatures=[],
        error=None,
    )
    signed_result = ValidationResult(
        file_path=Path("/documents/signed.pdf"),
        is_signed=True,
        signature_count=1,
        all_valid=True,
        all_trusted=True,
        signatures=[_signature_info(certificate_bytes=b"dummy-certificate-bytes")],
        error=None,
    )
    cases = [
        ("empty", None),
        ("error", error_result),
        ("unsigned", unsigned_result),
        ("signatures", signed_result),
    ]
    for state, result in cases:
        dialog = ValidationDialog(result=result)
        try:
            assert dialog.state == state
            assert_accessible(dialog, f"ValidationDialog({state})")
        finally:
            _cleanup(qapp, dialog)


def test_trust_issuer_dialog_accessible(qapp, tmp_path):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Accessible Root CA")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_paths=[])
    dialog = TrustIssuerDialog(certificate=cert, trust_store=store)
    try:
        dialog.confirm_checkbox.setChecked(True)
        assert_accessible(dialog, "TrustIssuerDialog")
    finally:
        _cleanup(qapp, dialog)

    untrusted = ValidationResult(
        file_path=Path("/documents/untrusted.pdf"),
        is_signed=True,
        signature_count=1,
        all_valid=False,
        all_trusted=False,
        signatures=[
            _signature_info(
                status=SignatureStatus.INTACT_UNTRUSTED,
                status_message="Signature is intact but signer certificate is not trusted",
                trusted=False,
                integrity_ok=True,
                timestamp_trusted=False,
                certificate_bytes=cert.public_bytes(serialization.Encoding.DER),
            )
        ],
        error=None,
    )
    validation = ValidationDialog(result=untrusted)
    try:
        assert len(validation.trust_issuer_buttons) == 1
        assert_accessible(validation, "ValidationDialog(untrusted)")
    finally:
        _cleanup(qapp, validation)


def test_export_report_dialog_states_accessible(qapp, tmp_path):
    dialog = ExportReportDialog(validation_result=None)
    try:
        assert_accessible(dialog, "ExportReportDialog(form)")
    finally:
        _cleanup(qapp, dialog)

    result = ValidationResult(
        file_path=Path("/documents/sample.pdf"),
        is_signed=True,
        signature_count=1,
        all_valid=True,
        signatures=[_signature_info()],
        error=None,
    )
    success_dialog = ExportReportDialog(validation_result=result)
    try:
        success_dialog._show_success(tmp_path / "report.pdf")
        _pump(qapp)
        assert_accessible(success_dialog, "ExportReportDialog(success)")
    finally:
        _cleanup(qapp, success_dialog)


def test_certificate_details_dialog_accessible(qapp, cert_der):
    dialog = CertificateDetailsDialog(cert_bytes=cert_der)
    try:
        assert_accessible(dialog, "CertificateDetailsDialog")
    finally:
        _cleanup(qapp, dialog)


def test_nss_wizard_pages_accessible(qapp, tmp_path):
    dialog = NSSSetupWizard(nss_path=tmp_path / ".nss")
    try:
        pages = (
            ("welcome", dialog.welcome_page),
            ("progress", dialog.progress_page),
            ("success", dialog.success_page),
            ("error", dialog.error_page),
        )
        for name, page in pages:
            dialog.stack.setCurrentWidget(page)
            _pump(qapp)
            assert_accessible(dialog, f"NSSSetupWizard({name})")
    finally:
        _cleanup(qapp, dialog)


def test_progress_dialog_busy_and_finished_accessible(qapp, tmp_path):
    files = [tmp_path / "a.pdf", tmp_path / "b.pdf"]
    dialog = ProgressDialog(files=files)
    try:
        assert_accessible(dialog, "ProgressDialog(busy)")
        result = ValidationResult(
            file_path=files[0],
            is_signed=True,
            signature_count=1,
            all_valid=True,
            signatures=[_signature_info()],
            error=None,
        )
        del result
        outcome = SignOutcome(
            total=2,
            successful=1,
            failed=1,
            cancelled=False,
            results=[
                SignFileResult(
                    input_path=files[0],
                    output_path=tmp_path / "a_signed.pdf",
                    success=True,
                ),
                SignFileResult(
                    input_path=files[1],
                    output_path=None,
                    success=False,
                    error="Signing failed",
                ),
            ],
        )
        dialog.finish(outcome)
        _pump(qapp)
        assert_accessible(dialog, "ProgressDialog(finished)")
    finally:
        _cleanup(qapp, dialog)


# ---------------------------------------------------------------------------
# 2. Keyboard shortcuts and help/shortcuts copy
# ---------------------------------------------------------------------------


def test_clear_action_has_no_delete_shortcut(qapp, monkeypatch, tmp_path):
    from pdfsigner.gui import main_window as main_module
    from pdfsigner.gui.main_window import MainWindow

    settings = Settings(
        nss_db_path=tmp_path / ".nss",
        dry_run=False,
        recent_files_enabled=False,
        pin_cache_enabled=False,
        system_notifications_enabled=False,
        log_level="WARNING",
        theme="light",
    )
    monkeypatch.setattr(main_module, "get_settings", lambda: settings)
    store = RecentFilesStore(path=tmp_path / "recent.json")
    monkeypatch.setattr(main_module, "get_recent_files_store", lambda: store)
    window = MainWindow()
    try:
        sequences = [seq.toString() for seq in window.clear_action.shortcuts()]
        assert sequences == ["Ctrl+L"]
    finally:
        window.close()
        window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        qapp.processEvents()


def test_help_and_shortcuts_do_not_mention_removed_delete_or_plus_button(qapp):
    plain_help = re.sub(r"<[^>]+>", " ", help_html())
    plain_help = re.sub(r"\s+", " ", plain_help)
    assert not re.search(r"\bDelete?\b", plain_help)
    assert not re.search(r"['\"]?\+['\"]? button", plain_help, re.IGNORECASE)
    assert "Add PDFs" in plain_help

    groups = shortcut_groups()
    descriptions = [description for _, entries in groups for description, _ in entries]
    sequences = [sequence for _, entries in groups for _, sequence in entries]
    assert all("Delete" not in item and "Del" not in item for item in descriptions)
    assert all(seq not in {"Delete", "Del"} for seq in sequences)
    assert "Ctrl+L" in sequences
    assert all(seq_ != "+" for seq_ in sequences)


# ---------------------------------------------------------------------------
# 3. Static source audits
# ---------------------------------------------------------------------------


def test_gui_source_has_no_emoji_or_decorative_glyphs() -> None:
    offenders: list[str] = []
    for path in sorted(GUI_DIR.rglob("*.py")):
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            match = EMOJI_PATTERN.search(line)
            if match:
                char = match.group(0)
                offenders.append(
                    f"{path.relative_to(GUI_DIR)}:{lineno}: U+{ord(char):04X} in {line.strip()!r}"
                )
    assert offenders == [], "Emoji/decorative glyphs found in GUI source:\n" + "\n".join(offenders)


def test_gui_source_has_no_inline_stylesheets() -> None:
    offenders: list[str] = []
    for path in sorted(GUI_DIR.rglob("*.py")):
        relative = path.relative_to(GUI_DIR).as_posix()
        if relative in {"theme.py", "app.py"}:
            continue
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if "setStyleSheet" in line:
                offenders.append(f"{relative}:{lineno}: {line.strip()}")
    message = "Inline stylesheets found (use QSS/theme tokens):\n" + "\n".join(offenders)
    assert offenders == [], message


def test_gui_source_has_no_hardcoded_hex_colors() -> None:
    offenders: list[str] = []
    for path in sorted(GUI_DIR.rglob("*.py")):
        if path.name in HEX_ALLOWED_FILES:
            continue
        text = path.read_text(encoding="utf-8")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if HEX_COLOR_PATTERN.search(line):
                offenders.append(f"{path.relative_to(GUI_DIR)}:{lineno}: {line.strip()}")
    assert offenders == [], "Hard-coded hex colors found outside tokens:\n" + "\n".join(offenders)


def test_stylesheet_has_no_global_outline_removal_and_has_focus_selectors() -> None:
    for theme_name in ("light", "dark"):
        css = theme.render_stylesheet(theme_name)
        assert css
        assert not re.search(r"(^|})\s*\*\s*\{[^}]*outline\s*:\s*none", css), (
            f"{theme_name}: global outline: none found"
        )
        selectors_required = [
            "QPushButton:focus",
            "QToolButton:focus",
            "QLineEdit:focus",
            "QComboBox:focus",
            "QSpinBox:focus",
            "QDoubleSpinBox:focus",
            "QCheckBox:focus",
            "QRadioButton:focus",
            "QPlainTextEdit:focus",
            "QTextEdit:focus",
            "QTabBar::tab:focus",
            "QMenu::item:focus",
        ]
        for selector in selectors_required:
            assert selector in css, f"{theme_name}: missing focus selector {selector!r}"


# ---------------------------------------------------------------------------
# 4. Keyboard behaviour and focus
# ---------------------------------------------------------------------------


def test_pin_dialog_enter_accepts_with_non_empty_pin(qapp):
    dialog = PinDialog(dry_run=False)
    try:
        dialog.show()
        dialog.pin_entry.setFocus()
        _pump(qapp)
        assert dialog.pin_entry.hasFocus()
        dialog.pin_entry.setText("1234")
        _pump(qapp)
        QTest.keyClick(dialog.pin_entry, Qt.Key.Key_Return)
        _pump(qapp)
        assert dialog.result() == QDialog.DialogCode.Accepted
        assert not dialog.isVisible()
    finally:
        _cleanup(qapp, dialog)


def test_info_and_settings_escape_closes_with_rejected(qapp, monkeypatch, tmp_path):
    monkeypatch.setattr(settings_mod, "get_settings", lambda: _isolated_settings())
    monkeypatch.setattr(settings_mod, "apply_theme", lambda app, theme_name: None)
    factories = [
        ("About", AboutDialog),
        ("Help", HelpDialog),
        ("Shortcuts", ShortcutsDialog),
    ]
    for name, cls in factories:
        dialog = cls()
        try:
            dialog.show()
            dialog.activateWindow()
            _pump(qapp)
            QTest.keyClick(dialog, Qt.Key.Key_Escape)
            _pump(qapp)
            assert not dialog.isVisible(), f"{name} did not close on Esc"
            assert dialog.result() == QDialog.DialogCode.Rejected, name
        finally:
            _cleanup(qapp, dialog)

    settings_dialog = settings_mod.SettingsDialog(config_path=tmp_path / "missing.toml")
    try:
        settings_dialog.show()
        settings_dialog.activateWindow()
        _pump(qapp)
        assert not settings_dialog._is_dirty()
        QTest.keyClick(settings_dialog, Qt.Key.Key_Escape)
        _pump(qapp)
        assert not settings_dialog.isVisible(), "Settings did not close on Esc"
        assert settings_dialog.result() == QDialog.DialogCode.Rejected
    finally:
        _cleanup(qapp, settings_dialog)


def test_key_controls_receive_focus_and_tab_moves_focus(qapp, monkeypatch, tmp_path):
    dialog = PinDialog(dry_run=True)
    try:
        dialog.show()
        dialog.activateWindow()
        dialog.pin_entry.setFocus()
        _pump(qapp)
        assert dialog.focusWidget() is dialog.pin_entry
        assert dialog.pin_entry.hasFocus()
        QTest.keyClick(dialog.pin_entry, Qt.Key.Key_Tab)
        _pump(qapp)
        assert dialog.focusWidget() is not None
        assert dialog.focusWidget() is not dialog.pin_entry
    finally:
        _cleanup(qapp, dialog)

    monkeypatch.setattr(settings_mod, "get_settings", lambda: _isolated_settings())
    monkeypatch.setattr(settings_mod, "apply_theme", lambda app, theme_name: None)
    settings_dialog = settings_mod.SettingsDialog(config_path=tmp_path / "missing.toml")
    try:
        settings_dialog.show()
        settings_dialog.activateWindow()
        settings_dialog.search_edit.setFocus()
        _pump(qapp)
        assert settings_dialog.focusWidget() is settings_dialog.search_edit
    finally:
        _cleanup(qapp, settings_dialog)


def test_main_window_focus_lands_on_a_key_control(window_env, tmp_path, qapp):
    from pdfsigner.gui.main_window import MainWindow

    window = MainWindow()
    try:
        window.show()
        window.activateWindow()
        _wait_until(
            qapp,
            lambda: not window._cert_loading
            and window.cert_selector.selected_certificate() is not None,
        )
        _pump(qapp, 0.05)
        focus = qapp.focusWidget()
        assert focus is not None
        assert focus is window.add_button or window.isAncestorOf(focus)
        window.add_button.setFocus()
        _pump(qapp)
        assert window.add_button.hasFocus()
    finally:
        _cleanup(qapp, window)


def test_receipt_actions_are_accessible(qapp):
    from pdfsigner.gui.widgets.job_panel import JobPanel

    panel = JobPanel()
    try:
        panel.finish("success", "Signed 1 file", folder=None)
        panel.set_receipt_available(True)
        panel.resize(420, 180)
        assert panel.save_receipt_button.isVisibleTo(panel)
        assert panel.save_receipt_button.accessibleName() == "Save verification receipt…"
        assert panel.save_receipt_button.accessibleDescription()
        assert_accessible(panel, "JobPanel(receipt)")
    finally:
        _cleanup(qapp, panel)

    signed_result = ValidationResult(
        file_path=Path("/documents/signed.pdf"),
        is_signed=True,
        signature_count=1,
        all_valid=True,
        all_trusted=True,
        signatures=[
            _signature_info(
                certificate_bytes=b"dummy-certificate-bytes",
                trust_anchor="CN=Test CA",
            )
        ],
        error=None,
    )
    dialog = ValidationDialog(result=signed_result)
    try:
        assert dialog.receipt_button is not None
        assert dialog.receipt_button.text() == "Save verification receipt…"
        assert dialog.receipt_button.accessibleName() == "Save verification receipt…"
        assert dialog.receipt_button.accessibleDescription()
        assert_accessible(dialog, "ValidationDialog(signed-with-receipt)")
    finally:
        _cleanup(qapp, dialog)
