"""Design-system, theme and accessibility audit for the PySide6 UI.

Covers WCAG contrast of design tokens, tokenized QSS rendering and icon
references, ``ui_kit`` primitives (brand mark, shadows, headers, keycaps,
toasts), icon asset validity, and accessibility/static code audits.
"""

from __future__ import annotations

import ast
import re
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from PySide6.QtCore import Qt
from PySide6.QtGui import QImage, QPalette, qAlpha
from PySide6.QtWidgets import (
    QApplication,
    QGraphicsDropShadowEffect,
    QWidget,
)

from pdfsigner.gui import theme
from pdfsigner.gui.dialogs.pin_dialog import PinDialog
from pdfsigner.gui.dialogs.progress_dialog import ProgressDialog
from pdfsigner.gui.dialogs.signature_options_dialog import SignatureOptionsDialog
from pdfsigner.gui.widgets.cert_selector import CertificateSelectorWidget
from pdfsigner.gui.widgets.file_list import FileListWidget, FileRowWidget
from pdfsigner.gui.widgets.pdf_placement_view import PdfPlacementView
from pdfsigner.gui.widgets.ui_kit import (
    DialogHeader,
    KeyCap,
    Toast,
    apply_shadow,
    brand_pixmap,
)

pytestmark = pytest.mark.gui

GUI_DIR = Path(theme.__file__).resolve().parent
TOKEN_SETS = {"light": theme.LIGHT_TOKENS, "dark": theme.DARK_TOKENS}

# Foreground/background token pairs that must meet WCAG AA (4.5:1).
CONTRAST_PAIRS = [
    ("ink", "surface"),
    ("ink_soft", "surface"),
    ("muted", "surface"),
    ("ink", "surface_alt"),
    ("muted", "surface_alt"),
    ("accent", "surface"),
    ("accent_text", "accent"),
    ("accent_soft_text", "accent_soft"),
    ("success", "success_soft"),
    ("warning", "warning_soft"),
    ("error", "error_soft"),
    ("info", "info_soft"),
    ("error", "surface"),
    ("warning", "surface"),
    ("success", "surface"),
    ("ink", "warning_soft"),
]

REQUIRED_DESIGN_SELECTORS = [
    "QFrame#workspacePanel",
    "QFrame#signingRail",
    "QPushButton#primaryButton",
    "QComboBox::down-arrow",
    "QCheckBox::indicator:checked",
    "QListWidget#navList",
    "QFrame#toast",
    "QFrame#signatureCard",
]

ICON_SPECS = {
    "chevron-down.png": (12, 12),
    "chevron-up.png": (12, 12),
    "check.png": (16, 16),
    "radio-dot.png": (16, 16),
}

FORBIDDEN_IMPORT_ROOTS = {"gi", "Gtk", "Gdk", "Adw", "PyQt5", "PyQt6"}

FILES_WITH_ACCESSIBLE_NAMES = [
    "widgets/file_list.py",
    "widgets/cert_selector.py",
    "widgets/pdf_placement_view.py",
    "dialogs/pin_dialog.py",
    "dialogs/signature_options_dialog.py",
    "dialogs/progress_dialog.py",
    "dialogs/position_preview_dialog.py",
    "dialogs/certificate_details_dialog.py",
]


def _relative_luminance(hex_color: str) -> float:
    """Compute WCAG relative luminance for a ``#RRGGBB`` color."""
    value = hex_color.strip()
    if not value.startswith("#") or len(value) != 7:
        raise ValueError(f"Expected #RRGGBB color, got {hex_color!r}")
    channels = [int(value[index : index + 2], 16) / 255.0 for index in (1, 3, 5)]
    linear = [
        channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4
        for channel in channels
    ]
    return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]


def _contrast_ratio(foreground: str, background: str) -> float:
    """Compute the WCAG contrast ratio between two ``#RRGGBB`` colors."""
    lighter = max(_relative_luminance(foreground), _relative_luminance(background))
    darker = min(_relative_luminance(foreground), _relative_luminance(background))
    return (lighter + 0.05) / (darker + 0.05)


def _pump_until(qapp: QApplication, predicate, timeout: float = 1.2) -> bool:  # type: ignore[no-untyped-def]
    deadline = time.monotonic() + timeout
    while not predicate() and time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.005)
    qapp.processEvents()
    return bool(predicate())


def _pump_for(qapp: QApplication, duration: float) -> None:
    deadline = time.monotonic() + duration
    while time.monotonic() < deadline:
        qapp.processEvents()
        time.sleep(0.005)
    qapp.processEvents()


def _attribute_calls(source: str, attribute: str) -> list[ast.Call]:
    tree = ast.parse(source)
    calls: list[ast.Call] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == attribute
        ):
            calls.append(node)
    return calls


# ---------------------------------------------------------------------------
# 1. Design tokens: WCAG contrast
# ---------------------------------------------------------------------------


def test_contrast_helper_matches_wcag_reference() -> None:
    assert _contrast_ratio("#000000", "#FFFFFF") == pytest.approx(21.0, abs=0.01)
    assert _contrast_ratio("#123456", "#123456") == pytest.approx(1.0)


@pytest.mark.parametrize("theme_name", ["light", "dark"])
@pytest.mark.parametrize(("foreground", "background"), CONTRAST_PAIRS)
def test_design_token_contrast_meets_wcag_aa(
    theme_name: str,
    foreground: str,
    background: str,
) -> None:
    tokens = TOKEN_SETS[theme_name]
    ratio = _contrast_ratio(tokens[foreground], tokens[background])
    assert ratio >= 4.5, (
        f"{theme_name}: {foreground} ({tokens[foreground]}) on "
        f"{background} ({tokens[background]}) has contrast {ratio:.2f} < 4.5"
    )


@pytest.mark.parametrize("theme_name", ["light", "dark"])
def test_faint_placeholder_contrast_on_surface(theme_name: str) -> None:
    tokens = TOKEN_SETS[theme_name]
    ratio = _contrast_ratio(tokens["faint"], tokens["surface"])
    assert ratio >= 4.0, (
        f"{theme_name}: faint ({tokens['faint']}) on surface "
        f"({tokens['surface']}) has contrast {ratio:.2f} < 4.0"
    )


# ---------------------------------------------------------------------------
# 2. Theme rendering and stylesheet application
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("theme_name", ["light", "dark"])
def test_render_stylesheet_resolves_tokens_and_has_design_selectors(
    theme_name: str,
) -> None:
    css = theme.render_stylesheet(theme_name)
    assert css
    unresolved = re.findall(r"\$[A-Za-z_][A-Za-z0-9_]*", css)
    assert unresolved == [], f"Unresolved QSS tokens: {sorted(set(unresolved))}"
    for selector in REQUIRED_DESIGN_SELECTORS:
        assert selector in css, f"Missing selector {selector!r} in {theme_name} QSS"


@pytest.mark.parametrize("theme_name", ["light", "dark"])
def test_render_stylesheet_icon_assets_exist_on_disk(theme_name: str) -> None:
    css = theme.render_stylesheet(theme_name)
    urls = re.findall(r'url\(\s*["\']?([^"\')]+?)["\']?\s*\)', css)
    assert urls, f"{theme_name} QSS does not reference any icon assets"

    referenced_names = {Path(url).name for url in urls}
    expected_names = {
        f"check-{theme_name}.svg",
        f"chevron-{theme_name}.svg",
        f"chevron-up-{theme_name}.svg",
        f"radio-{theme_name}.svg",
    }
    assert expected_names <= referenced_names

    expected_dir = theme.UI_ICONS_DIR.resolve()
    for raw_url in urls:
        icon_path = Path(raw_url)
        assert icon_path.is_absolute(), f"Asset path is not absolute: {raw_url}"
        assert icon_path.is_file(), f"Missing icon asset referenced by QSS: {icon_path}"
        assert icon_path.resolve().parent == expected_dir, (
            f"{theme_name} QSS references asset from the wrong theme directory: {icon_path}"
        )


def test_apply_theme_sets_fusion_palette_and_toggles_stylesheet(
    qapp: QApplication,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    original_style = qapp.style().objectName() or "Fusion"
    original_palette = QPalette(qapp.palette())
    original_stylesheet = qapp.styleSheet()
    style_calls: list[str] = []
    real_set_style = qapp.setStyle

    def spy_set_style(style: str) -> object:
        style_calls.append(style)
        return real_set_style(style)

    monkeypatch.setattr(qapp, "setStyle", spy_set_style)
    try:
        assert theme.apply_theme(qapp, "dark") == "dark"
        assert style_calls == ["Fusion"]
        assert (
            qapp.palette().color(QPalette.ColorRole.Window).name().lower()
            == theme.DARK_TOKENS["bg"].lower()
        )
        dark_css = qapp.styleSheet()
        assert dark_css == theme.render_stylesheet("dark")

        assert theme.apply_theme(qapp, "light") == "light"
        assert style_calls == ["Fusion", "Fusion"]
        assert (
            qapp.palette().color(QPalette.ColorRole.Window).name().lower()
            == theme.LIGHT_TOKENS["bg"].lower()
        )
        light_css = qapp.styleSheet()
        assert light_css == theme.render_stylesheet("light")
        assert light_css != dark_css
    finally:
        qapp.setStyle(original_style)
        qapp.setPalette(original_palette)
        qapp.setStyleSheet(original_stylesheet)


# ---------------------------------------------------------------------------
# 3. ui_kit primitives
# ---------------------------------------------------------------------------


def test_brand_pixmap_returns_scaled_icon(qapp: QApplication) -> None:
    pixmap = brand_pixmap(36)
    assert not pixmap.isNull()
    width, height = pixmap.width(), pixmap.height()
    assert max(width, height) == 36
    assert 30 <= width <= 36
    assert 30 <= height <= 36
    assert abs(width - height) <= 4, "brand mark should be square-ish"
    assert not pixmap.toImage().isNull()


def test_brand_pixmap_scales_to_requested_size(qapp: QApplication) -> None:
    pixmap = brand_pixmap(64)
    assert not pixmap.isNull()
    assert max(pixmap.width(), pixmap.height()) == 64


def test_apply_shadow_attaches_drop_shadow_effect(qapp: QApplication) -> None:
    widget = QWidget()
    try:
        effect = apply_shadow(widget)
        assert isinstance(effect, QGraphicsDropShadowEffect)
        assert widget.graphicsEffect() is effect
        assert effect.blurRadius() == 34
        offset = effect.offset()
        assert offset.x() == 0
        assert offset.y() == 8
        assert effect.color().alpha() == 34
    finally:
        widget.deleteLater()

    custom_widget = QWidget()
    try:
        custom = apply_shadow(custom_widget, blur=12, y_offset=3, alpha=80)
        assert custom_widget.graphicsEffect() is custom
        assert custom.blurRadius() == 12
        assert custom.offset().x() == 0
        assert custom.offset().y() == 3
        assert custom.color().alpha() == 80
    finally:
        custom_widget.deleteLater()


def test_dialog_header_names_labels_and_subtitle_visibility(qapp: QApplication) -> None:
    header = DialogHeader("Sign documents", "Choose a certificate and continue")
    assert header.objectName() == "dialogHeader"
    assert header.title_label.objectName() == "dialogTitle"
    assert header.title_label.text() == "Sign documents"
    assert not header.title_label.isHidden()
    assert header.subtitle_label.objectName() == "caption"
    assert header.subtitle_label.text() == "Choose a certificate and continue"
    assert not header.subtitle_label.isHidden()

    empty_subtitle = DialogHeader("Title", "")
    assert empty_subtitle.subtitle_label.text() == ""
    assert empty_subtitle.subtitle_label.isHidden()

    default_subtitle = DialogHeader("Title")
    assert default_subtitle.subtitle_label.text() == ""
    assert default_subtitle.subtitle_label.isHidden()


def test_key_cap_object_name_text_and_alignment(qapp: QApplication) -> None:
    keycap = KeyCap("Ctrl+O")
    assert keycap.objectName() == "keyCap"
    assert keycap.text() == "Ctrl+O"
    assert keycap.alignment() == Qt.AlignmentFlag.AlignCenter
    assert keycap.property("keycap") is True


def test_toast_starts_hidden_and_is_click_through(qapp: QApplication) -> None:
    parent = QWidget()
    parent.resize(600, 400)
    toast = Toast(parent)
    try:
        assert toast.objectName() == "toast"
        assert toast.isHidden()
        assert not toast.isVisible()
        assert toast.focusPolicy() == Qt.FocusPolicy.NoFocus
        assert toast.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        assert toast.dot.objectName() == "toastDot"
        assert toast.dot.property("tone") == "info"
        assert toast.message_label.objectName() == "toastLabel"
        assert toast.property("tone") == "info"
        assert parent.findChild(QWidget, "toast") is toast
    finally:
        parent.deleteLater()


def test_toast_show_message_reposition_and_auto_hide(qapp: QApplication) -> None:
    parent = QWidget()
    parent.resize(600, 400)
    parent.show()
    qapp.processEvents()
    toast = Toast(parent, timeout_ms=3000)
    try:
        toast.show_message("Saved", tone="success", timeout_ms=50)
        qapp.processEvents()

        assert not toast.isHidden()
        assert toast.isVisible()
        assert toast.message_label.text() == "Saved"
        assert toast.property("tone") == "success"
        assert toast.dot.property("tone") == "success"

        # Positioned centered above the bottom edge, fully inside the parent.
        assert toast.x() >= 0
        assert toast.y() >= 0
        assert toast.x() + toast.width() <= parent.width()
        assert toast.y() + toast.height() <= parent.height()
        assert abs((toast.x() + toast.width() / 2) - (parent.width() / 2)) <= 1.5
        assert parent.height() - (toast.y() + toast.height()) == 22

        assert _pump_until(qapp, toast.isHidden, timeout=1.2), (
            "toast did not auto-hide after timeout and fade animation"
        )
        assert toast.isHidden()
    finally:
        toast.hide()
        parent.hide()
        parent.deleteLater()


def test_toast_repeated_show_message_resets_timer_and_tone(qapp: QApplication) -> None:
    parent = QWidget()
    parent.resize(600, 400)
    parent.show()
    qapp.processEvents()
    toast = Toast(parent, timeout_ms=3000)
    try:
        toast.show_message("First", tone="info", timeout_ms=40)
        assert _pump_until(qapp, lambda: not toast._hide_timer.isActive(), timeout=0.8), (
            "initial toast timeout never fired"
        )
        # Fade-out has begun; a repeated message must cancel it and restart timing.
        assert not toast.isHidden()

        toast.show_message("Second", tone="warning", timeout_ms=400)
        assert toast.message_label.text() == "Second"
        assert toast.property("tone") == "warning"
        assert toast.dot.property("tone") == "warning"
        assert toast._hide_timer.isActive()
        assert not toast.isHidden()

        # Longer than the first fade-out would have taken, well before the new timeout.
        _pump_for(qapp, 0.22)
        assert not toast.isHidden(), "old fade-out still hid the refreshed toast"
        assert toast.message_label.text() == "Second"

        assert _pump_until(qapp, toast.isHidden, timeout=1.2), "refreshed toast did not auto-hide"
    finally:
        toast.hide()
        parent.hide()
        parent.deleteLater()


@pytest.mark.parametrize("theme_name", ["light", "dark"])
def test_toast_qss_selectors_exist_for_tones_and_dot(theme_name: str) -> None:
    css = theme.render_stylesheet(theme_name)
    assert "QFrame#toast {" in css
    assert "QLabel#toastDot {" in css
    for tone in ("info", "success", "warning", "error"):
        assert f'QFrame#toast[tone="{tone}"]' in css
        assert f'QLabel#toastDot[tone="{tone}"]' in css


# ---------------------------------------------------------------------------
# 4. Icon assets
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("theme_name", ["light", "dark"])
def test_icon_directories_contain_all_expected_assets(theme_name: str) -> None:
    icons_dir = theme.ICONS_DIR / theme_name
    assert icons_dir.is_dir()
    assert sorted(path.name for path in icons_dir.glob("*.png")) == sorted(ICON_SPECS)


@pytest.mark.parametrize("theme_name", ["light", "dark"])
@pytest.mark.parametrize(("filename", "expected_size"), ICON_SPECS.items())
def test_icon_asset_is_valid_png_with_visible_pixels(
    qapp: QApplication,
    theme_name: str,
    filename: str,
    expected_size: tuple[int, int],
) -> None:
    path = theme.ICONS_DIR / theme_name / filename
    assert path.is_file()
    image = QImage(str(path))
    assert not image.isNull(), f"Could not load icon {path}"
    assert (image.width(), image.height()) == expected_size
    assert image.hasAlphaChannel()
    alpha_values = [
        qAlpha(image.pixel(x, y)) for y in range(image.height()) for x in range(image.width())
    ]
    assert any(alpha > 0 for alpha in alpha_values), f"Icon {path} has no visible pixels"


# ---------------------------------------------------------------------------
# 5. Accessibility and static audits
# ---------------------------------------------------------------------------


def test_gui_has_no_gtk_or_pyqt_imports() -> None:
    python_files = sorted(GUI_DIR.rglob("*.py"))
    assert python_files
    offenders: list[str] = []
    for path in python_files:
        source = path.read_text(encoding="utf-8")
        tree = ast.parse(source, filename=str(path))
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.split(".")[0] in FORBIDDEN_IMPORT_ROOTS:
                        offenders.append(
                            f"{path.relative_to(GUI_DIR)}:{node.lineno}: import {alias.name}"
                        )
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module.split(".")[0] in FORBIDDEN_IMPORT_ROOTS:
                    offenders.append(
                        f"{path.relative_to(GUI_DIR)}:{node.lineno}: from {module} import ..."
                    )
        if "gi.require_version" in source:
            offenders.append(f"{path.relative_to(GUI_DIR)}: gi.require_version")
    assert offenders == []


def test_accessible_names_on_file_list_widget(qapp: QApplication) -> None:
    widget = FileListWidget()
    try:
        assert widget.accessibleName().strip()
        assert widget.accessibleDescription().strip()

        widget.add_file(Path("/documents/report.pdf"))
        row = widget.findChild(FileRowWidget)
        assert row is not None
        assert row.info_button.accessibleName().strip()
        assert row.remove_button.accessibleName().strip()
        assert row.status_badge.accessibleName().strip()
    finally:
        widget.deleteLater()


def test_accessible_names_on_certificate_selector_widget(qapp: QApplication) -> None:
    widget = CertificateSelectorWidget()
    try:
        assert widget.accessibleName().strip()
        assert widget.accessibleDescription().strip()
        assert widget.combo.accessibleName().strip()
        assert widget.refresh_button.accessibleName().strip()
    finally:
        widget.deleteLater()


def test_accessible_names_on_placement_preview(qapp: QApplication) -> None:
    widget = PdfPlacementView()
    try:
        assert widget.accessibleName().strip()
        assert widget.accessibleDescription().strip()
    finally:
        widget.deleteLater()


def test_accessible_names_on_pin_and_progress_dialogs(qapp: QApplication) -> None:
    pin = PinDialog(dry_run=True, attempts_remaining=3)
    try:
        assert pin.attempts_label is not None
        assert pin.attempts_label.accessibleName().strip()
        assert pin.dry_run_hint.accessibleName().strip()
        assert pin.pin_entry.accessibleName().strip()
        assert pin.show_pin_toggle.accessibleName().strip()
        assert pin.error_label.accessibleName().strip()
        assert pin.cancel_button.accessibleName().strip()
        assert pin.ok_button.accessibleName().strip()
        assert pin.ok_button.objectName() == "primaryButton"
    finally:
        pin.deleteLater()

    progress = ProgressDialog(files=[])
    try:
        assert progress.progress_bar.accessibleName().strip()
        assert progress.cancel_button.accessibleName().strip()
    finally:
        progress.deleteLater()


def test_accessible_names_on_signature_options_dialog(qapp: QApplication) -> None:
    settings = SimpleNamespace(
        signature_template="default",
        default_signature_reason="",
        default_signature_location="",
        default_signature_contact="",
    )
    dialog = SignatureOptionsDialog(settings=settings)
    try:
        for control in (
            dialog.template_combo,
            dialog.page_combo,
            dialog.custom_page_entry,
            dialog.position_combo,
            dialog.preview_button,
            dialog.metadata_group,
            dialog.reason_entry,
            dialog.location_entry,
            dialog.contact_entry,
            dialog.cancel_button,
            dialog.sign_button,
        ):
            assert control.accessibleName().strip(), control.objectName()
        assert dialog.sign_button.objectName() == "primaryButton"
    finally:
        dialog.deleteLater()


def test_accessible_name_calls_exist_in_supported_modules() -> None:
    for relative_path in FILES_WITH_ACCESSIBLE_NAMES:
        source = (GUI_DIR / relative_path).read_text(encoding="utf-8")
        assert _attribute_calls(source, "setAccessibleName"), (
            f"{relative_path} no longer sets any accessible names"
        )
