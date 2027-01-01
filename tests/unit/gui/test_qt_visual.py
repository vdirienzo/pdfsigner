"""Deterministic offscreen visual regression tests (golden screenshots).

Golden regeneration::

    UPDATE_GOLDENS=1 QT_QPA_PLATFORM=offscreen \\
        uv run pytest tests/unit/gui/test_qt_visual.py -q

Set ``PDFSIGNER_SKIP_VISUAL=1`` to skip pixel comparison while still
checking that every scene/dialog can be grabbed without being null.
"""

from __future__ import annotations

import os
import tempfile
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
from PIL import Image, ImageChops, ImageStat
from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QMessageBox

from pdfsigner.config.settings import Settings
from pdfsigner.core.signature import template_renderer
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
from pdfsigner.gui.dialogs.help_dialog import HelpDialog
from pdfsigner.gui.dialogs.nss_wizard import NSSSetupWizard
from pdfsigner.gui.dialogs.pin_dialog import PinDialog
from pdfsigner.gui.dialogs.position_preview_dialog import PositionPreviewDialog
from pdfsigner.gui.dialogs.progress_dialog import ProgressDialog
from pdfsigner.gui.dialogs.shortcuts_dialog import ShortcutsDialog
from pdfsigner.gui.dialogs.signature_options_dialog import SignatureOptionsDialog
from pdfsigner.gui.dialogs.template_editor_dialog import TemplateEditorDialog
from pdfsigner.gui.dialogs.validation_dialog import ValidationDialog
from pdfsigner.gui.models import (
    CertificateChoice,
    SignFileResult,
    SignOutcome,
)
from pdfsigner.gui.recent_files import RecentFilesStore

pytestmark = pytest.mark.gui

GOLDEN_DIR = Path(__file__).resolve().parent / "golden"
FAIL_DIR = Path(tempfile.gettempdir()) / "pdfsigner-visual-failures"

MAX_MEAN_DIFF = 2.0
MAX_FRACTION_OVER_24 = 0.02

SCENE_NAMES = (
    "main_window",
    "settings_general",
    "signature_options",
    "validation_valid",
    "pin_dry_run",
)


@pytest.fixture(scope="module")
def visual_cert_der() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = issuer = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Tests"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Visual Signer"),
        ]
    )
    now = datetime(2025, 1, 1, tzinfo=UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(0xABCDEF1234567890)
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


class _FixedDatetime(datetime):
    """Freeze the timestamps rendered inside signature template previews."""

    @classmethod
    def now(cls, tz=None):  # noqa: D102 - datetime override
        fixed = datetime(2025, 5, 6, 14, 30)
        if tz is not None:
            return fixed.replace(tzinfo=tz)
        return fixed


@pytest.fixture(autouse=True)
def _restore_light_theme(qapp, monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setattr(template_renderer, "datetime", _FixedDatetime)
    yield
    theme.apply_theme(qapp, "light")


def _pump(qapp: QApplication, duration: float = 0.03) -> None:
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.002)
    qapp.processEvents()


def _wait_until(qapp: QApplication, predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        qapp.processEvents()
        if predicate():
            return True
        time.sleep(0.005)
    qapp.processEvents()
    return bool(predicate())


def _isolated_settings(**overrides) -> Settings:
    values = settings_mod._default_settings_values()
    values.update(overrides)
    return Settings(**values)


def _make_visual_pdf(path: Path) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=595, height=842)
        page.insert_text((72, 96), "Service Agreement", fontsize=20)
        page.insert_text((72, 132), "Between Northwind LLC and Contoso S.A.", fontsize=11)
        page.insert_text((72, 170), "1. Scope of services", fontsize=12)
        page.insert_text(
            (72, 192),
            "The provider will deliver the agreed consulting work.",
            fontsize=10,
        )
        page.insert_text((72, 214), "2. Payment terms", fontsize=12)
        page.insert_text((72, 236), "Invoices are due within thirty calendar days.", fontsize=10)
        page.insert_text((72, 720), "Signed for the parties", fontsize=10)
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _signature_info(**overrides) -> SignatureInfo:
    defaults = {
        "signer_name": "Alice Signer",
        "signer_email": "alice@example.com",
        "signing_time": datetime(2025, 5, 6, 14, 30),
        "is_timestamp_valid": True,
        "certificate_issuer": "PDFSigner Test CA",
        "certificate_serial": "ABC123",
        "certificate_valid_from": datetime(2024, 1, 1),
        "certificate_valid_to": datetime(2027, 1, 1),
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


def _valid_result() -> ValidationResult:
    return ValidationResult(
        file_path=Path("/documents/sample.pdf"),
        is_signed=True,
        signature_count=1,
        all_valid=True,
        all_trusted=True,
        signatures=[_signature_info(certificate_bytes=b"visual-certificate-bytes")],
        error=None,
    )


def _fixed_certificate() -> CertificateChoice:
    return CertificateChoice(
        label="Test Signer",
        display_name="Test Signer",
        subject="CN=Test Signer,O=PDFSigner Tests",
        issuer="CN=Test CA,O=PDFSigner Tests",
        serial_number="ABC123",
        not_before="2024-01-01T00:00:00+00:00",
        not_after="2030-01-01T00:00:00+00:00",
        pkcs11_id=b"TEST-CERT-ID",
        days_until_expiry=365,
    )


def _build_main_window(qapp, monkeypatch, tmp_path, theme_name: str):
    from pdfsigner.gui import main_window as main_module
    from pdfsigner.gui.main_window import MainWindow

    settings = _isolated_settings(
        dry_run=True,
        nss_db_path=Path("/home/user/.nss"),
        recent_files_enabled=False,
        pin_cache_enabled=False,
        system_notifications_enabled=False,
        log_level="WARNING",
        theme=theme_name,
        signature_template="default",
    )
    monkeypatch.setattr(main_module, "get_settings", lambda: settings)
    store = RecentFilesStore(path=tmp_path / "recent.json")
    monkeypatch.setattr(main_module, "get_recent_files_store", lambda: store)
    monkeypatch.setattr(
        main_module.QMessageBox,
        "critical",
        lambda *args, **kwargs: QMessageBox.StandardButton.Ok,
    )
    # Prevent the startup dry-run certificate worker from mutating the scene.
    monkeypatch.setattr(MainWindow, "_load_dry_run_certificates", lambda self: None)

    window = MainWindow()
    window.file_list.add_file(Path("/documents/contract.pdf"))
    window.file_list.add_file(Path("/documents/lease.pdf"))
    window.file_list.update_file_status(Path("/documents/contract.pdf"), "signed", "")
    window.file_list.update_file_status(Path("/documents/lease.pdf"), "pending", "")
    window.cert_selector.set_certificates([_fixed_certificate()])
    window.statusBar().showMessage("Ready")
    window.resize(1120, 740)
    window.show()
    _pump(qapp, 0.05)
    return window


def _build_settings_general(qapp, monkeypatch, tmp_path):
    settings = _isolated_settings(
        nss_db_path=Path("/home/user/.nss"),
        recent_files_enabled=True,
        system_notifications_enabled=True,
    )
    monkeypatch.setattr(settings_mod, "get_settings", lambda: settings)
    monkeypatch.setattr(settings_mod, "apply_theme", lambda app, theme_name: None)
    dialog = settings_mod.SettingsDialog(config_path=tmp_path / "missing_golden.toml")
    dialog.nav_list.setCurrentRow(0)
    dialog.resize(900, 640)
    dialog.show()
    _pump(qapp, 0.03)
    return dialog


def _build_signature_options(qapp, tmp_path):
    pdf = _make_visual_pdf(tmp_path / "contract.pdf")
    settings = SimpleNamespace(
        signature_template="default",
        default_signature_reason="",
        default_signature_location="",
        default_signature_contact="",
    )
    dialog = SignatureOptionsDialog(settings=settings, preview_files=[pdf])
    dialog.resize(880, 600)
    dialog.show()
    _pump(qapp, 0.03)
    dialog.preview_panel.refresh_now()
    _pump(qapp, 0.03)
    return dialog


def _build_validation_valid(qapp):
    dialog = ValidationDialog(result=_valid_result())
    dialog.resize(700, 580)
    dialog.show()
    _pump(qapp, 0.03)
    return dialog


def _build_pin_dry_run(qapp):
    dialog = PinDialog(dry_run=True, attempts_remaining=3)
    dialog.resize(460, 300)
    dialog.show()
    _pump(qapp, 0.03)
    return dialog


def _build_scene(qapp, monkeypatch, tmp_path: Path, scene: str, theme_name: str):
    assert theme.apply_theme(qapp, theme_name) == theme_name
    if scene == "main_window":
        return _build_main_window(qapp, monkeypatch, tmp_path, theme_name)
    if scene == "settings_general":
        return _build_settings_general(qapp, monkeypatch, tmp_path)
    if scene == "signature_options":
        return _build_signature_options(qapp, tmp_path)
    if scene == "validation_valid":
        return _build_validation_valid(qapp)
    if scene == "pin_dry_run":
        return _build_pin_dry_run(qapp)
    raise AssertionError(f"Unknown scene: {scene}")


def _grab(widget, qapp: QApplication, actual_path: Path) -> Image.Image:
    qapp.processEvents()
    pixmap = widget.grab()
    assert not pixmap.isNull(), "widget.grab() returned a null pixmap"
    assert pixmap.width() > 0 and pixmap.height() > 0
    assert pixmap.save(str(actual_path), "PNG")
    image = Image.open(actual_path).convert("RGB")
    return image


def _compare_images(actual: Image.Image, golden_path: Path) -> tuple[float, float]:
    with Image.open(golden_path) as golden_raw:
        golden = golden_raw.convert("RGB")
    assert actual.size == golden.size, (
        f"Golden size {golden.size} differs from actual {actual.size}"
    )
    diff = ImageChops.difference(actual, golden)
    stat = ImageStat.Stat(diff)
    mean_diff = sum(stat.mean) / len(stat.mean)
    red, green, blue = diff.split()
    channel_max = ImageChops.lighter(ImageChops.lighter(red, green), blue)
    histogram = channel_max.histogram()
    total = actual.size[0] * actual.size[1]
    over = sum(histogram[25:])
    fraction_over = over / total
    return mean_diff, fraction_over


def _fail_dir() -> Path:
    try:
        FAIL_DIR.mkdir(parents=True, exist_ok=True)
        return FAIL_DIR
    except OSError:
        return Path(tempfile.gettempdir())


@pytest.mark.parametrize("theme_name", ["light", "dark"])
@pytest.mark.parametrize("scene", SCENE_NAMES)
def test_golden_scene(
    scene: str,
    theme_name: str,
    qapp: QApplication,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    widget = _build_scene(qapp, monkeypatch, tmp_path, scene, theme_name)
    actual_path = tmp_path / f"{scene}_{theme_name}.png"
    try:
        image = _grab(widget, qapp, actual_path)
    finally:
        widget.hide()
        if hasattr(widget, "_cert_loading"):
            widget.close()
        widget.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        qapp.processEvents()

    if os.environ.get("UPDATE_GOLDENS") == "1":
        GOLDEN_DIR.mkdir(parents=True, exist_ok=True)
        golden_path = GOLDEN_DIR / f"{scene}_{theme_name}.png"
        image.save(golden_path, format="PNG")
        return

    if os.environ.get("PDFSIGNER_SKIP_VISUAL") == "1":
        return

    golden_path = GOLDEN_DIR / f"{scene}_{theme_name}.png"
    if not golden_path.is_file():
        pytest.fail(
            f"Missing golden {golden_path}. Regenerate with:\n"
            "UPDATE_GOLDENS=1 QT_QPA_PLATFORM=offscreen "
            "uv run pytest tests/unit/gui/test_qt_visual.py -q"
        )

    mean_diff, fraction_over = _compare_images(image, golden_path)
    if mean_diff > MAX_MEAN_DIFF or fraction_over > MAX_FRACTION_OVER_24:
        failure_path = _fail_dir() / f"visual_fail_{scene}_{theme_name}.png"
        image.save(failure_path, format="PNG")
        pytest.fail(
            f"Visual difference in {scene} ({theme_name}): "
            f"mean_diff={mean_diff:.3f} (limit {MAX_MEAN_DIFF}), "
            f"pixels_diff>24={fraction_over:.4f} (limit {MAX_FRACTION_OVER_24}).\n"
            f"See {failure_path} and {golden_path}.\n"
            "If the change is intentional regenerate with UPDATE_GOLDENS=1."
        )


# ---------------------------------------------------------------------------
# Smoke draw of every primary dialog (no golden required)
# ---------------------------------------------------------------------------


def _cleanup(qapp, widget) -> None:
    try:
        widget.hide()
        if isinstance(widget, ProgressDialog):
            widget.deleteLater()
        else:
            widget.close()
            widget.deleteLater()
    except RuntimeError:
        pass
    QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
    qapp.processEvents()


def test_smoke_draw_all_primary_dialogs(
    qapp: QApplication,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
    visual_cert_der: bytes,
) -> None:
    theme.apply_theme(qapp, "light")
    pdf = _make_visual_pdf(tmp_path / "smoke.pdf")
    pdf_two_pages = tmp_path / "smoke2.pdf"
    doc = fitz.open()
    try:
        doc.new_page(width=400, height=600)
        doc.new_page(width=400, height=600)
        doc.save(str(pdf_two_pages))
    finally:
        doc.close()

    settings = _isolated_settings(
        nss_db_path=Path("/home/user/.nss"),
        recent_files_enabled=True,
        system_notifications_enabled=True,
    )
    monkeypatch.setattr(settings_mod, "get_settings", lambda: settings)
    monkeypatch.setattr(settings_mod, "apply_theme", lambda app, theme_name: None)

    options_settings = SimpleNamespace(
        signature_template="default",
        default_signature_reason="",
        default_signature_location="",
        default_signature_contact="",
    )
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

    built = [
        ("AboutDialog", AboutDialog()),
        ("HelpDialog", HelpDialog()),
        ("ShortcutsDialog", ShortcutsDialog()),
        ("SettingsDialog", settings_mod.SettingsDialog(config_path=tmp_path / "missing.toml")),
        ("PinDialog", PinDialog()),
        ("PinDialog(dry-run)", PinDialog(dry_run=True, attempts_remaining=2)),
        (
            "SignatureOptionsDialog",
            SignatureOptionsDialog(settings=options_settings, preview_files=[pdf]),
        ),
        (
            "PositionPreviewDialog",
            PositionPreviewDialog(
                pdf_path=pdf_two_pages,
                page_spec="last",
                template_name="default",
            ),
        ),
        ("TemplateEditorDialog", TemplateEditorDialog()),
        ("ValidationDialog(empty)", ValidationDialog(result=None)),
        ("ValidationDialog(error)", ValidationDialog(result=error_result)),
        ("ValidationDialog(unsigned)", ValidationDialog(result=unsigned_result)),
        ("ValidationDialog(signatures)", ValidationDialog(result=_valid_result())),
        ("ExportReportDialog(form)", ExportReportDialog(validation_result=_valid_result())),
        (
            "ExportReportDialog(success)",
            ExportReportDialog(validation_result=_valid_result()),
        ),
        ("CertificateDetailsDialog", CertificateDetailsDialog(cert_bytes=visual_cert_der)),
        ("NSSSetupWizard", NSSSetupWizard(nss_path=tmp_path / ".nss")),
        (
            "ProgressDialog(busy)",
            ProgressDialog(files=[Path("/documents/a.pdf"), Path("/documents/b.pdf")]),
        ),
        (
            "ProgressDialog(finished)",
            ProgressDialog(files=[Path("/documents/a.pdf"), Path("/documents/b.pdf")]),
        ),
    ]
    success_export = built[14][1]
    assert isinstance(success_export, ExportReportDialog)
    success_export._show_success(tmp_path / "report.pdf")
    finished_progress = built[18][1]
    assert isinstance(finished_progress, ProgressDialog)
    finished_progress.finish(
        SignOutcome(
            total=2,
            successful=1,
            failed=0,
            cancelled=False,
            results=[
                SignFileResult(
                    input_path=Path("/documents/a.pdf"),
                    output_path=Path("/documents/a_signed.pdf"),
                    success=True,
                ),
                SignFileResult(
                    input_path=Path("/documents/b.pdf"),
                    output_path=Path("/documents/b_signed.pdf"),
                    success=True,
                ),
            ],
        )
    )

    created: list[object] = []
    try:
        for name, dialog in built:
            created.append(dialog)
            dialog.resize(dialog.width(), dialog.height())
            dialog.show()
            if isinstance(dialog, PositionPreviewDialog):
                _wait_until(
                    qapp,
                    lambda: not dialog._tasks and dialog._state != "loading",
                )
            else:
                QTest.qWait(10)
            pixmap = dialog.grab()
            assert not pixmap.isNull(), f"{name}: grab() returned null pixmap"
            assert pixmap.width() > 0 and pixmap.height() > 0, f"{name}: empty grab size"
            dialog.hide()
            dialog.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            qapp.processEvents()
            created.remove(dialog)
    finally:
        for widget in created:
            _cleanup(qapp, widget)
