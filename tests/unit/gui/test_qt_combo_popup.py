"""Tests for the global QComboBox popup sizing helpers.

``prepare_combo_popup`` widens the popup view so item labels are never elided
(``ElideNone``) and caps the requested width to the available screen width.
``install_combo_popup_sizer`` wires a single application-wide event filter so
every combo in the app (including dialogs created after startup) is fixed.
"""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest
from PySide6.QtCore import QEvent, QPoint, QPointF, Qt
from PySide6.QtGui import QKeyEvent, QMouseEvent, QWheelEvent
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QAbstractItemView, QApplication, QComboBox, QWidget

from pdfsigner.config.settings import Settings
from pdfsigner.gui import theme
from pdfsigner.gui.dialogs import settings_dialog as sd
from pdfsigner.gui.dialogs.settings_dialog import SettingsDialog
from pdfsigner.gui.dialogs.signature_options_dialog import SignatureOptionsDialog
from pdfsigner.gui.models import CertificateChoice
from pdfsigner.gui.widgets import ui_kit
from pdfsigner.gui.widgets.cert_selector import CertificateSelectorWidget
from pdfsigner.gui.widgets.ui_kit import (
    ComboPopupSizer,
    install_combo_popup_sizer,
    prepare_combo_popup,
)

pytestmark = pytest.mark.gui

LONG_LABELS = [
    "John Smith (TEST) · expires in 365 day(s)",
    "Automatic (find free space)",
    "Custom (select in preview)...",
]

MAX_VISIBLE_CAP = 15
SIZER_ATTR = "_combo_popup_sizer"


def _longest_width(combo: QComboBox) -> int:
    view = combo.view()
    metrics = view.fontMetrics()
    return max(
        (metrics.horizontalAdvance(combo.itemText(index)) for index in range(combo.count())),
        default=0,
    )


def _cert_choice(
    display_name: str,
    *,
    days: int = 365,
    pkcs11_id: bytes = b"id",
) -> CertificateChoice:
    return CertificateChoice(
        label=display_name,
        display_name=display_name,
        subject=f"CN={display_name}, O=Test",
        issuer="CN=Test CA, O=Certificate Authority, C=AR",
        serial_number="1234567890ABCDEF",
        not_before="2026-01-01T00:00:00+00:00",
        not_after="2027-01-01T00:00:00+00:00",
        pkcs11_id=pkcs11_id,
        days_until_expiry=days,
    )


def _make_combo(labels: list[str]) -> QComboBox:
    combo = QComboBox()
    combo.addItems(labels)
    return combo


@pytest.fixture
def clean_combo_sizer(qapp: QApplication):
    """Restore the application-wide combo sizer state after each test."""
    previous = getattr(qapp, SIZER_ATTR, None)
    if isinstance(previous, ComboPopupSizer):
        previous.uninstall()
        try:
            delattr(qapp, SIZER_ATTR)
        except AttributeError:
            pass
    try:
        yield
    finally:
        current = getattr(qapp, SIZER_ATTR, None)
        if isinstance(current, ComboPopupSizer):
            current.uninstall()
            try:
                delattr(qapp, SIZER_ATTR)
            except AttributeError:
                pass
        if isinstance(previous, ComboPopupSizer):
            previous.install()
            setattr(qapp, SIZER_ATTR, previous)


# ---------------------------------------------------------------------------
# prepare_combo_popup
# ---------------------------------------------------------------------------


def test_prepare_combo_popup_fits_long_labels_without_elision(qapp: QApplication) -> None:
    combo = _make_combo(LONG_LABELS)
    try:
        prepare_combo_popup(combo)
        view = combo.view()
        screen = combo.screen() or qapp.primaryScreen()
        available_width = screen.availableGeometry().width()

        assert view.textElideMode() == Qt.TextElideMode.ElideNone
        assert view.minimumWidth() >= view.sizeHintForColumn(0)
        assert view.minimumWidth() >= _longest_width(combo)
        assert view.minimumWidth() <= available_width
        assert view.horizontalScrollBarPolicy() == Qt.ScrollBarPolicy.ScrollBarAsNeeded
        assert combo.maxVisibleItems() >= combo.count()
        assert combo.maxVisibleItems() <= MAX_VISIBLE_CAP
    finally:
        combo.deleteLater()


def test_prepare_combo_popup_is_idempotent(qapp: QApplication) -> None:
    combo = _make_combo(LONG_LABELS)
    try:
        prepare_combo_popup(combo)
        view = combo.view()
        first_width = view.minimumWidth()
        first_elide = view.textElideMode()
        first_visible = combo.maxVisibleItems()
        first_policy = view.horizontalScrollBarPolicy()

        prepare_combo_popup(combo)
        assert view.minimumWidth() == first_width
        assert view.textElideMode() == first_elide
        assert combo.maxVisibleItems() == first_visible
        assert view.horizontalScrollBarPolicy() == first_policy
    finally:
        combo.deleteLater()


def test_prepare_combo_popup_caps_width_and_visible_items(qapp: QApplication) -> None:
    labels = [f"Certificate {index}: {'X' * 200} · expires in 365 day(s)" for index in range(25)]
    combo = _make_combo(labels)
    try:
        prepare_combo_popup(combo)
        view = combo.view()
        screen = combo.screen() or qapp.primaryScreen()
        available_width = screen.availableGeometry().width()

        assert view.textElideMode() == Qt.TextElideMode.ElideNone
        assert combo.maxVisibleItems() == MAX_VISIBLE_CAP
        assert view.minimumWidth() <= available_width
        popup = view.window()
        if popup is not combo and popup is not None:
            assert popup.minimumWidth() <= available_width
    finally:
        combo.deleteLater()


def test_prepare_combo_popup_updates_when_items_change(qapp: QApplication) -> None:
    combo = _make_combo(["Short"])
    try:
        prepare_combo_popup(combo)
        view = combo.view()
        short_width = view.minimumWidth()
        combo.addItem("A much longer certificate display name (TEST) · expires in 12 day(s)")
        prepare_combo_popup(combo)
        assert view.minimumWidth() > short_width
        assert view.minimumWidth() >= _longest_width(combo)
        assert view.textElideMode() == Qt.TextElideMode.ElideNone
    finally:
        combo.deleteLater()


def test_prepare_combo_popup_handles_empty_combo(qapp: QApplication) -> None:
    combo = QComboBox()
    try:
        prepare_combo_popup(combo)
        view = combo.view()
        assert view.textElideMode() == Qt.TextElideMode.ElideNone
        assert view.minimumWidth() >= max(0, view.sizeHintForColumn(0))
        assert combo.maxVisibleItems() >= 1
    finally:
        combo.deleteLater()


def test_prepare_combo_popup_fits_all_rows_vertically(qapp: QApplication) -> None:
    combo = _make_combo([f"Option {index} label" for index in range(7)])
    combo.resize(240, 32)
    combo.show()
    qapp.processEvents()
    combo.setFocus()
    try:
        prepare_combo_popup(combo)
        view = combo.view()
        visible_rows = min(combo.count(), combo.maxVisibleItems())
        expected_min_height = view.sizeHintForRow(0) * visible_rows
        assert view.minimumHeight() >= expected_min_height

        combo.showPopup()
        qapp.processEvents()
        view = combo.view()
        last_rect = view.visualRect(view.model().index(combo.count() - 1, 0))
        assert last_rect.bottom() < view.viewport().height()
        assert not view.verticalScrollBar().isVisible()
    finally:
        combo.hidePopup()
        combo.hide()
        combo.deleteLater()


# ---------------------------------------------------------------------------
# install_combo_popup_sizer / ComboPopupSizer
# ---------------------------------------------------------------------------


def test_install_combo_popup_sizer_is_idempotent(qapp: QApplication, clean_combo_sizer) -> None:
    first = install_combo_popup_sizer(qapp)
    second = install_combo_popup_sizer(qapp)
    try:
        assert isinstance(first, ComboPopupSizer)
        assert first is second
        assert getattr(qapp, SIZER_ATTR) is first
        assert first.is_installed()
        assert len(qapp.findChildren(ComboPopupSizer)) == 1
    finally:
        if isinstance(first, ComboPopupSizer):
            first.uninstall()


def test_installed_sizer_runs_prepare_only_once_per_event(
    qapp: QApplication,
    clean_combo_sizer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    install_combo_popup_sizer(qapp)
    install_combo_popup_sizer(qapp)
    calls: list[QComboBox] = []
    original = ui_kit.prepare_combo_popup

    def spy(combo_arg: QComboBox) -> None:
        calls.append(combo_arg)
        original(combo_arg)

    monkeypatch.setattr(ui_kit, "prepare_combo_popup", spy)
    combo = _make_combo(LONG_LABELS)
    try:
        QApplication.sendEvent(combo, QEvent(QEvent.Type.FocusIn))
        assert calls == [combo]
        calls.clear()
        QApplication.sendEvent(combo, QEvent(QEvent.Type.Enter))
        assert calls == [combo]
    finally:
        combo.deleteLater()


def _trigger_event(event_type: QEvent.Type) -> QEvent:
    point = QPointF(4.0, 4.0)
    if event_type == QEvent.Type.MouseButtonPress:
        return QMouseEvent(
            QEvent.Type.MouseButtonPress,
            point,
            point,
            Qt.MouseButton.LeftButton,
            Qt.MouseButton.LeftButton,
            Qt.KeyboardModifier.NoModifier,
        )
    if event_type == QEvent.Type.Wheel:
        return QWheelEvent(
            point,
            point,
            QPoint(0, 0),
            QPoint(0, -120),
            Qt.MouseButton.NoButton,
            Qt.KeyboardModifier.NoModifier,
            Qt.ScrollPhase.NoScrollPhase,
            False,
        )
    if event_type == QEvent.Type.KeyPress:
        return QKeyEvent(
            QEvent.Type.KeyPress,
            Qt.Key.Key_A,
            Qt.KeyboardModifier.NoModifier,
        )
    return QEvent(event_type)


@pytest.mark.parametrize(
    "event_type",
    [
        QEvent.Type.Enter,
        QEvent.Type.FocusIn,
        QEvent.Type.MouseButtonPress,
        QEvent.Type.Wheel,
        QEvent.Type.KeyPress,
    ],
)
def test_event_filter_prepares_combo_on_trigger_events(
    qapp: QApplication,
    clean_combo_sizer,
    event_type: QEvent.Type,
) -> None:
    install_combo_popup_sizer(qapp)
    combo = _make_combo(LONG_LABELS)
    try:
        view = combo.view()
        # Force stale state to prove the filter runs prepare_combo_popup.
        view.setMinimumWidth(1)
        view.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        combo.setMaxVisibleItems(1)

        QApplication.sendEvent(combo, _trigger_event(event_type))
        assert view.textElideMode() == Qt.TextElideMode.ElideNone
        assert view.minimumWidth() >= _longest_width(combo)
        assert combo.maxVisibleItems() >= combo.count()
    finally:
        combo.hidePopup()
        combo.deleteLater()


def test_event_filter_does_not_consume_events(qapp: QApplication, clean_combo_sizer) -> None:
    sizer = install_combo_popup_sizer(qapp)
    assert sizer is not None
    combo = _make_combo(LONG_LABELS)
    try:
        for event_type in (
            QEvent.Type.Enter,
            QEvent.Type.FocusIn,
            QEvent.Type.MouseButtonPress,
            QEvent.Type.Wheel,
            QEvent.Type.KeyPress,
        ):
            assert sizer.eventFilter(combo, QEvent(event_type)) is False
    finally:
        combo.deleteLater()


def test_event_filter_ignores_non_combo_widgets(
    qapp: QApplication,
    clean_combo_sizer,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sizer = install_combo_popup_sizer(qapp)
    assert sizer is not None
    calls: list[QComboBox] = []
    monkeypatch.setattr(ui_kit, "prepare_combo_popup", lambda combo: calls.append(combo))
    widget = QWidget()
    try:
        assert sizer.eventFilter(widget, QEvent(QEvent.Type.Enter)) is False
        QApplication.sendEvent(widget, QEvent(QEvent.Type.Enter))
        assert calls == []
    finally:
        widget.deleteLater()


def test_event_filter_updates_width_after_items_change(
    qapp: QApplication,
    clean_combo_sizer,
) -> None:
    install_combo_popup_sizer(qapp)
    combo = _make_combo(["Short"])
    try:
        view = combo.view()
        send_enter = QEvent(QEvent.Type.Enter)
        QApplication.sendEvent(combo, send_enter)
        first_width = view.minimumWidth()

        combo.addItem("Alejandro Fernández Rodríguez (DNI 30123456) · expires in 365 day(s)")
        QApplication.sendEvent(combo, QEvent(QEvent.Type.Enter))
        assert view.minimumWidth() > first_width
        assert view.minimumWidth() >= _longest_width(combo)
        assert view.textElideMode() == Qt.TextElideMode.ElideNone
    finally:
        combo.deleteLater()


def test_key_click_alt_down_prepares_combo(qapp: QApplication, clean_combo_sizer) -> None:
    install_combo_popup_sizer(qapp)
    combo = _make_combo(LONG_LABELS)
    combo.resize(160, 32)
    combo.show()
    qapp.processEvents()
    try:
        view = combo.view()
        view.setMinimumWidth(1)
        view.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        combo.setMaxVisibleItems(1)
        QTest.keyClick(combo, Qt.Key.Key_Down, Qt.KeyboardModifier.AltModifier)
        qapp.processEvents()
        assert view.textElideMode() == Qt.TextElideMode.ElideNone
        assert view.minimumWidth() >= _longest_width(combo)
        assert combo.maxVisibleItems() >= combo.count()
    finally:
        combo.hidePopup()
        combo.hide()
        combo.deleteLater()


def test_show_event_fits_popup_container(qapp: QApplication, clean_combo_sizer) -> None:
    install_combo_popup_sizer(qapp)
    combo = _make_combo(LONG_LABELS)
    combo.resize(160, 32)
    combo.show()
    qapp.processEvents()
    try:
        view = combo.view()
        popup = view.window()
        assert isinstance(view, QAbstractItemView)
        # Reset sizing so the Show handler has to re-apply it.
        view.setMinimumWidth(1)
        view.setTextElideMode(Qt.TextElideMode.ElideMiddle)
        popup.setMinimumWidth(0)

        QApplication.sendEvent(view, QEvent(QEvent.Type.Show))
        assert view.textElideMode() == Qt.TextElideMode.ElideNone
        assert view.minimumWidth() >= _longest_width(combo)
        assert popup.minimumWidth() >= _longest_width(combo)
        assert view.minimumHeight() >= view.sizeHintForRow(0) * combo.count()
    finally:
        combo.hide()
        combo.deleteLater()


# ---------------------------------------------------------------------------
# Integration: real dialogs / widgets
# ---------------------------------------------------------------------------


def _assert_combos_fit(combos: list[QComboBox], qapp: QApplication) -> None:
    assert combos, "expected at least one combo box"
    screen = qapp.primaryScreen()
    assert screen is not None
    available_width = screen.availableGeometry().width()
    for combo in combos:
        prepare_combo_popup(combo)
        view = combo.view()
        assert view.textElideMode() == Qt.TextElideMode.ElideNone
        assert view.minimumWidth() >= max(0, view.sizeHintForColumn(0))
        if combo.count() > 0:
            assert view.minimumWidth() >= _longest_width(combo)
            assert combo.maxVisibleItems() >= min(combo.count(), MAX_VISIBLE_CAP)
        assert view.minimumWidth() <= available_width


def test_certificate_selector_combos_fit_long_certificates(qapp: QApplication) -> None:
    widget = CertificateSelectorWidget()
    try:
        widget.set_certificates(
            [
                _cert_choice("John Smith (TEST)", days=365, pkcs11_id=b"id-1"),
                _cert_choice(
                    "Alejandro Fernández Rodríguez (DNI 30123456)",
                    days=730,
                    pkcs11_id=b"id-2",
                ),
            ]
        )
        _assert_combos_fit(widget.findChildren(QComboBox), qapp)
        combo = widget.combo
        labels = [combo.itemText(index) for index in range(combo.count())]
        assert any("John Smith (TEST)" in label for label in labels)
        assert any("Alejandro Fernández Rodríguez" in label for label in labels)
        view = combo.view()
        assert view.minimumWidth() >= max(
            view.fontMetrics().horizontalAdvance(label) for label in labels
        )
    finally:
        widget.deleteLater()


def test_signature_options_dialog_combos_fit_long_labels(qapp: QApplication) -> None:
    settings = SimpleNamespace(
        signature_template="default",
        default_signature_reason="",
        default_signature_location="",
        default_signature_contact="",
    )
    dialog = SignatureOptionsDialog(settings=settings)
    try:
        combos = dialog.findChildren(QComboBox)
        assert dialog.position_combo in combos
        _assert_combos_fit(combos, qapp)
        position_labels = [
            dialog.position_combo.itemText(index) for index in range(dialog.position_combo.count())
        ]
        assert "Automatic (find free space)" in position_labels
        assert "Custom (select in preview)..." in position_labels
        view = dialog.position_combo.view()
        assert view.minimumWidth() >= view.fontMetrics().horizontalAdvance(
            "Custom (select in preview)..."
        )
    finally:
        dialog.deleteLater()


def test_settings_dialog_combos_fit_long_labels(
    qapp: QApplication,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    values = sd._default_settings_values()
    monkeypatch.setattr(sd, "get_settings", lambda: Settings(**values))
    monkeypatch.setattr(sd, "apply_theme", lambda app, selected: None)
    dialog = SettingsDialog(config_path=tmp_path / "missing_config.toml")
    try:
        combos = dialog.findChildren(QComboBox)
        assert len(combos) >= 5
        _assert_combos_fit(combos, qapp)
    finally:
        dialog.deleteLater()


def test_apply_theme_does_not_break_popup_sizing_after_theme_switch(
    qapp: QApplication,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Sizing works with the real theme stylesheet applied (QSS padding)."""
    original_stylesheet = qapp.styleSheet()
    try:
        theme.apply_theme(qapp, "light")
        combo = _make_combo(LONG_LABELS)
        try:
            prepare_combo_popup(combo)
            view = combo.view()
            assert view.minimumWidth() >= _longest_width(combo)
            assert view.minimumWidth() >= view.sizeHintForColumn(0)
            assert view.textElideMode() == Qt.TextElideMode.ElideNone
        finally:
            combo.deleteLater()
    finally:
        qapp.setStyleSheet(original_stylesheet)
