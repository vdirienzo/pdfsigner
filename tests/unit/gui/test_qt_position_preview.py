"""Tests for the Qt placement widget and position preview dialog."""

from __future__ import annotations

import time
from pathlib import Path
from unittest.mock import Mock

import fitz
import pytest
from PIL import Image
from PySide6.QtCore import QEvent, QPointF, Qt
from PySide6.QtGui import QCloseEvent, QColor, QImage, QKeyEvent, QMouseEvent
from PySide6.QtWidgets import QApplication, QDialog

from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    clamp_custom_position,
)
from pdfsigner.gui import pdf_preview
from pdfsigner.gui.dialogs import position_preview_dialog as dialog_mod
from pdfsigner.gui.dialogs.position_preview_dialog import (
    PositionPreviewDialog,
    format_position_readout,
    format_preview_error,
    format_scope_label,
    multipage_visual_copy_warning,
    qimage_from_pil,
    render_template_qimage,
)
from pdfsigner.gui.pdf_preview import PdfPreviewError, RenderedPage
from pdfsigner.gui.widgets import pdf_placement_view as view_mod
from pdfsigner.gui.widgets.pdf_placement_view import (
    PdfPlacementView,
    image_from_rendered_page,
)

pytestmark = pytest.mark.gui

MM_TO_PT = 72.0 / 25.4
USER_SECRET = "user-secret"  # noqa: S105
WRONG_SECRET = "wrong-password"  # noqa: S105


def _wait_until(qapp, predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError("timed out waiting for condition")
        qapp.processEvents()
        time.sleep(0.005)
    qapp.processEvents()


def _page_image(width: int = 20, height: int = 30) -> QImage:
    image = QImage(width, height, QImage.Format.Format_RGB32)
    image.fill(QColor(255, 255, 255))
    return image


def _rendered_page(
    page_index: int = 0,
    display_width: float = 595.0,
    display_height: float = 842.0,
    width_px: int = 60,
    height_px: int = 84,
) -> RenderedPage:
    stride = width_px * 3
    return RenderedPage(
        page_index=page_index,
        width_px=width_px,
        height_px=height_px,
        stride=stride,
        samples=b"\x00" * (stride * height_px),
        display_width=display_width,
        display_height=display_height,
    )


def _mouse_event(
    event_type: QEvent.Type,
    x: float,
    y: float,
    button: Qt.MouseButton,
    buttons: Qt.MouseButton,
) -> QMouseEvent:
    return QMouseEvent(
        event_type,
        QPointF(x, y),
        QPointF(x, y),
        button,
        buttons,
        Qt.KeyboardModifier.NoModifier,
    )


@pytest.fixture
def placement_view(qapp):
    view = PdfPlacementView()
    view.setMinimumSize(0, 0)
    view.resize(440, 440)
    changes: list[CustomPosition] = []
    page_requests: list[int] = []
    view.position_changed.connect(changes.append)
    view.page_requested.connect(page_requests.append)
    return view, changes, page_requests


@pytest.fixture
def two_page_pdf(tmp_path: Path) -> Path:
    path = tmp_path / "sample.pdf"
    doc = fitz.open()
    doc.new_page(width=400.0, height=500.0)
    doc.new_page(width=400.0, height=500.0)
    doc.save(path)
    doc.close()
    return path


@pytest.fixture
def corrupt_pdf(tmp_path: Path) -> Path:
    path = tmp_path / "corrupt.pdf"
    path.write_bytes(b"this is not a valid pdf file")
    return path


@pytest.fixture
def encrypted_pdf(tmp_path: Path) -> Path:
    path = tmp_path / "encrypted.pdf"
    doc = fitz.open()
    try:
        doc.new_page(width=400.0, height=500.0)
        doc.save(
            path,
            encryption=fitz.PDF_ENCRYPT_AES_256,
            owner_pw="owner-secret",
            user_pw=USER_SECRET,
        )
    finally:
        doc.close()
    return path


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


class TestHelpers:
    def test_image_from_rendered_page_uses_bytes_stride_and_copies(self):
        samples = bytes(
            [
                255,
                0,
                0,
                0,
                255,
                0,
                0,
                0,
                255,
                255,
                255,
                255,
            ]
        )
        rendered = RenderedPage(
            page_index=0,
            width_px=2,
            height_px=2,
            stride=6,
            samples=samples,
            display_width=100.0,
            display_height=100.0,
        )
        image = image_from_rendered_page(rendered)
        assert not image.isNull()
        assert image.width() == 2
        assert image.height() == 2
        assert image.pixelColor(0, 0) == QColor(255, 0, 0)
        assert image.pixelColor(1, 0) == QColor(0, 255, 0)
        assert image.pixelColor(0, 1) == QColor(0, 0, 255)
        assert image.pixelColor(1, 1) == QColor(255, 255, 255)

    def test_qimage_from_pil(self):
        pil = Image.new("RGB", (4, 3), "red")
        image = qimage_from_pil(pil)
        assert not image.isNull()
        assert image.width() == 4
        assert image.height() == 3
        assert image.pixelColor(0, 0) == QColor(255, 0, 0)
        assert dialog_mod.qimage_from_pil is qimage_from_pil

    def test_format_scope_label(self):
        single = format_scope_label("doc.pdf", 1)
        multiple = format_scope_label("doc.pdf", 3)
        assert "doc.pdf" in single
        assert "doc.pdf" in multiple
        assert "3" in multiple
        assert single != multiple

    def test_format_position_readout(self):
        readout = format_position_readout(CustomPosition(0.25, 0.5))
        assert "25%" in readout
        assert "50%" in readout

    def test_multipage_visual_copy_warning_only_for_multi_page_selection(self):
        assert multipage_visual_copy_warning("all", 1) is None
        assert multipage_visual_copy_warning("last", 3) is None
        assert multipage_visual_copy_warning("2", 3) is None
        all_pages = multipage_visual_copy_warning("all", 3)
        assert all_pages is not None
        assert "visual-only" in all_pages.lower()
        assert "one digital signature" in all_pages.lower()
        ranged = multipage_visual_copy_warning("1-3", 3)
        assert ranged is not None
        assert "visual-only" in ranged.lower()

    def test_format_preview_error_all_kinds(self):
        messages = {
            kind: format_preview_error(PdfPreviewError(kind))
            for kind in (
                "encrypted",
                "password_incorrect",
                "corrupt",
                "unreadable",
                "out_of_range",
                "other",
            )
        }
        assert all(messages.values())
        assert len(set(messages.values())) == len(messages)
        assert "page" in messages["out_of_range"].lower()
        assert "encrypted" in messages["encrypted"].lower()
        assert "password" in messages["encrypted"].lower()
        assert "incorrect" in messages["password_incorrect"].lower()
        assert "password" in messages["password_incorrect"].lower()
        assert "corrupt" in messages["corrupt"].lower()

    def test_render_template_qimage_builtin(self):
        image = render_template_qimage("default", width_px=240)
        assert image is not None
        assert not image.isNull()
        assert image.width() == 240
        assert render_template_qimage("") is None

    def test_render_template_qimage_fallbacks(self, monkeypatch):
        def fail_render(*args, **kwargs):
            raise RuntimeError("render failed")

        monkeypatch.setattr(dialog_mod, "load_template", lambda name: object())
        monkeypatch.setattr(dialog_mod, "render_preview", fail_render)
        assert render_template_qimage("default") is None

        monkeypatch.setattr(dialog_mod, "load_template", lambda name: None)
        assert render_template_qimage("missing") is None

    def test_render_template_qimage_passes_width_and_templates_dir(self, monkeypatch):
        template = object()
        pil = Image.new("RGB", (8, 4), "white")
        calls: list[tuple[object, int, object]] = []

        monkeypatch.setattr(dialog_mod, "load_template", lambda name: template)

        def fake_render(template_arg, width_px=400, height_px=None, templates_dir=None):
            calls.append((template_arg, width_px, templates_dir))
            return pil

        monkeypatch.setattr(dialog_mod, "render_preview", fake_render)
        monkeypatch.setattr(dialog_mod, "get_builtin_templates_dir", lambda: Path("/templates"))
        image = render_template_qimage("default", width_px=120)
        assert image is not None
        assert image.width() == 8
        assert image.height() == 4
        assert calls == [(template, 120, Path("/templates"))]


# ---------------------------------------------------------------------------
# PdfPlacementView
# ---------------------------------------------------------------------------


class TestPdfPlacementView:
    def test_minimum_size_and_accessible_name(self, qapp):
        view = PdfPlacementView()
        assert view.minimumSize().width() >= 480
        assert view.minimumSize().height() >= 360
        assert view.accessibleName() == "Signature placement preview"
        assert "50%" in view.accessibleDescription()
        assert "50%" in view.accessibleDescription()
        assert view.focusPolicy() == Qt.FocusPolicy.StrongFocus

    def test_validation_and_clamping(self, placement_view):
        view, changes, page_requests = placement_view

        with pytest.raises(ValueError):
            view.set_page(_page_image(), 0.0, 100.0)
        with pytest.raises(ValueError):
            view.set_page(_page_image(), float("nan"), 100.0)
        with pytest.raises(ValueError):
            view.set_page(_page_image(), 100.0, float("inf"))
        with pytest.raises(TypeError):
            view.set_page("not-an-image", 100.0, 100.0)
        with pytest.raises(ValueError):
            view.set_stamp_size(-1.0, 10.0)
        with pytest.raises(TypeError):
            view.set_position((0.5, 0.5))

        view.set_page(_page_image(), 595.0, 842.0)
        view.set_stamp_size(50.0, 20.0)
        view.set_position(CustomPosition(0.2, 0.3))
        assert view.get_position() == CustomPosition(0.2, 0.3)
        assert view.position == CustomPosition(0.2, 0.3)

        view.set_position(CustomPosition(1.0, 1.0))
        expected = clamp_custom_position(
            CustomPosition(1.0, 1.0),
            595.0,
            842.0,
            50.0 * MM_TO_PT,
            20.0 * MM_TO_PT,
        )
        assert view.get_position() == expected
        assert view.get_position().x < 1.0
        assert view.get_position().y < 1.0
        assert changes == []
        assert page_requests == []
        assert "100%" not in view.accessibleDescription()
        assert "Position:" in view.accessibleDescription()

    def test_page_load_clamps_existing_position(self, placement_view):
        view, changes, _ = placement_view
        view.set_stamp_size(50.0, 20.0)
        view.set_position(CustomPosition(1.0, 1.0))
        view.set_page(_page_image(), 400.0, 400.0)
        expected = clamp_custom_position(
            CustomPosition(1.0, 1.0),
            400.0,
            400.0,
            50.0 * MM_TO_PT,
            20.0 * MM_TO_PT,
        )
        assert view.get_position() == expected
        assert changes == []

    def test_clear_page_resets_page_state(self, placement_view):
        view, _, _ = placement_view
        view.set_stamp_size(50.0, 20.0)
        view.set_page(_page_image(), 400.0, 564.0)
        view.clear_page()
        assert view._page_image is None
        assert view._display_width == 0.0
        assert view._display_height == 0.0
        assert view._layout is None
        assert view.get_position() == CustomPosition(0.5, 0.5)

    def test_click_drag_keyboard_and_page_requests(self, placement_view):
        view, changes, page_requests = placement_view

        view.set_page(_page_image(), 400.0, 400.0)
        view.set_stamp_size(20.0, 10.0)
        view.set_position(CustomPosition(0.5, 0.5))
        view._update_layout(440.0, 440.0)

        # Canvas (120, 140) with padding 20 and scale 1 -> display (100, 120).
        assert view._process_click(120.0, 140.0) is True
        expected_click = clamp_custom_position(
            CustomPosition(100.0 / 400.0, 120.0 / 400.0),
            400.0,
            400.0,
            20.0 * MM_TO_PT,
            10.0 * MM_TO_PT,
        )
        assert view.get_position() == expected_click
        assert changes[-1] == expected_click

        # Clicking inside the stamp does not recenter it.
        layout = view._current_layout()
        assert layout is not None
        stamp = view._stamp_canvas_rect(layout)
        assert stamp is not None
        center_x = (stamp[0] + stamp[2]) / 2.0
        center_y = (stamp[1] + stamp[3]) / 2.0
        before = len(changes)
        assert view._process_click(center_x, center_y) is False
        assert len(changes) == before

        # Drag from inside the stamp preserves the grab offset.
        view.set_position(CustomPosition(0.5, 0.5))
        changes.clear()
        view._update_layout(440.0, 440.0)
        layout = view._current_layout()
        assert layout is not None
        stamp = view._stamp_canvas_rect(layout)
        assert stamp is not None
        start_x = stamp[0] + 10.0
        start_y = stamp[1] + 8.0
        assert view._drag_begin(start_x, start_y) is True
        assert view._dragging is True
        assert view.cursor().shape() == Qt.CursorShape.ClosedHandCursor
        assert view._drag_update(50.0, 30.0) is True
        moved = view.get_position()
        assert moved.x == pytest.approx(0.625)
        assert moved.y == pytest.approx(0.575)
        assert changes[-1] == moved
        view._drag_end()
        assert view._dragging is False
        assert view._drag_update(10.0, 10.0) is False

        # Keyboard nudge: arrow keys move 1 mm, Shift moves 10 mm.
        dx = 1.0 * MM_TO_PT / 400.0
        large_dx = 10.0 * MM_TO_PT / 400.0

        view.set_position(CustomPosition(0.5, 0.5))
        changes.clear()
        assert view._handle_key(view_mod._KEY_LEFT, False) is True
        assert view.get_position().x == pytest.approx(0.5 - dx)
        assert view.get_position().y == pytest.approx(0.5)
        assert changes[-1] == view.get_position()

        view.set_position(CustomPosition(0.5, 0.5))
        changes.clear()
        assert view._handle_key(view_mod._KEY_UP, False) is True
        assert view.get_position().y == pytest.approx(0.5 - dx)

        view.set_position(CustomPosition(0.5, 0.5))
        changes.clear()
        assert view._handle_key(view_mod._KEY_RIGHT, True) is True
        assert view.get_position().x == pytest.approx(0.5 + large_dx)

        view.set_position(CustomPosition(0.0, 0.5))
        changes.clear()
        assert view._handle_key(view_mod._KEY_LEFT, False) is True
        assert changes == []

        assert view._handle_key(999999, False) is False

        assert view._handle_key(view_mod._KEY_PAGE_UP, False) is True
        assert view._handle_key(view_mod._KEY_PAGE_DOWN, False) is True
        assert page_requests == [-1, 1]

    def test_keyboard_events_emit_signals(self, placement_view):
        view, changes, page_requests = placement_view
        view.set_page(_page_image(), 400.0, 400.0)
        view.set_stamp_size(20.0, 10.0)
        view.set_position(CustomPosition(0.5, 0.5))
        view._update_layout(440.0, 440.0)

        event = QKeyEvent(
            QEvent.Type.KeyPress,
            Qt.Key.Key_Right.value,
            Qt.KeyboardModifier.ShiftModifier,
        )
        QApplication.sendEvent(view, event)
        assert view.get_position().x == pytest.approx(0.5 + 10.0 * MM_TO_PT / 400.0)
        assert len(changes) == 1

        page_event = QKeyEvent(
            QEvent.Type.KeyPress,
            Qt.Key.Key_PageDown.value,
            Qt.KeyboardModifier.NoModifier,
        )
        QApplication.sendEvent(view, page_event)
        assert page_requests == [1]

    def test_mouse_events_click_and_drag(self, placement_view):
        view, changes, _ = placement_view
        view.set_page(_page_image(), 400.0, 400.0)
        view.set_stamp_size(20.0, 10.0)
        view.set_position(CustomPosition(0.5, 0.5))
        view._update_layout(440.0, 440.0)

        QApplication.sendEvent(
            view,
            _mouse_event(
                QEvent.Type.MouseButtonPress,
                120.0,
                140.0,
                Qt.MouseButton.LeftButton,
                Qt.MouseButton.LeftButton,
            ),
        )
        QApplication.sendEvent(
            view,
            _mouse_event(
                QEvent.Type.MouseButtonRelease,
                120.0,
                140.0,
                Qt.MouseButton.LeftButton,
                Qt.MouseButton.NoButton,
            ),
        )
        expected_click = clamp_custom_position(
            CustomPosition(100.0 / 400.0, 120.0 / 400.0),
            400.0,
            400.0,
            20.0 * MM_TO_PT,
            10.0 * MM_TO_PT,
        )
        assert view.get_position() == expected_click
        assert changes[-1] == expected_click

        view.set_position(CustomPosition(0.5, 0.5))
        changes.clear()
        view._update_layout(440.0, 440.0)
        layout = view._current_layout()
        assert layout is not None
        stamp = view._stamp_canvas_rect(layout)
        assert stamp is not None
        start_x = stamp[0] + 10.0
        start_y = stamp[1] + 8.0

        QApplication.sendEvent(
            view,
            _mouse_event(
                QEvent.Type.MouseButtonPress,
                start_x,
                start_y,
                Qt.MouseButton.LeftButton,
                Qt.MouseButton.LeftButton,
            ),
        )
        QApplication.sendEvent(
            view,
            _mouse_event(
                QEvent.Type.MouseMove,
                start_x + 50.0,
                start_y + 30.0,
                Qt.MouseButton.NoButton,
                Qt.MouseButton.LeftButton,
            ),
        )
        QApplication.sendEvent(
            view,
            _mouse_event(
                QEvent.Type.MouseButtonRelease,
                start_x + 50.0,
                start_y + 30.0,
                Qt.MouseButton.LeftButton,
                Qt.MouseButton.NoButton,
            ),
        )
        moved = view.get_position()
        assert moved.x == pytest.approx(0.625)
        assert moved.y == pytest.approx(0.575)
        assert changes[-1] == moved

    def test_paints_without_page_template_and_with_template(self, qapp, placement_view):
        view, _, _ = placement_view
        view.show()
        qapp.processEvents()
        assert not view.grab().isNull()

        view.set_page(_page_image(60, 84), 400.0, 400.0)
        view.set_stamp_size(20.0, 10.0)
        assert not view.grab().isNull()

        template = QImage(40, 20, QImage.Format.Format_RGB32)
        template.fill(QColor(0, 128, 255))
        view.set_template_image(template)
        assert not view.grab().isNull()

        view.set_template_image(None)
        assert not view.grab().isNull()
        view.close()

    def test_field_overlay_draws_existing_field_rectangle(self, qapp, placement_view):
        view, _, _ = placement_view
        view.set_page(_page_image(60, 84), 400.0, 400.0)
        view.set_stamp_size(20.0, 10.0)
        view.show()
        qapp.processEvents()
        view.grab()
        base = view.grab().toImage()

        assert view.field_rect is None
        view.set_field_overlay((50.0, 100.0, 200.0, 180.0), "Sig1")
        assert view.field_rect == (50.0, 100.0, 200.0, 180.0)
        assert view._field_display_rect() == (50.0, 220.0, 200.0, 300.0)
        qapp.processEvents()
        overlaid = view.grab().toImage()
        assert overlaid != base

        view.clear_field_overlay()
        assert view.field_rect is None
        assert view._field_label == ""
        qapp.processEvents()
        assert view.grab().toImage() == base

        view.set_field_overlay(None, "ignored")
        assert view.field_rect is None
        with pytest.raises(ValueError):
            view.set_field_overlay((1.0, 2.0, 3.0))
        with pytest.raises(ValueError):
            view.set_field_overlay((1.0, 2.0, float("nan"), 4.0))
        view.close()

    def test_hover_updates_cursor_and_focus_flag(self, placement_view):
        view, _, _ = placement_view
        view.set_page(_page_image(), 400.0, 400.0)
        view.set_stamp_size(20.0, 10.0)
        view.set_position(CustomPosition(0.5, 0.5))
        view._update_layout(440.0, 440.0)
        layout = view._current_layout()
        assert layout is not None
        stamp = view._stamp_canvas_rect(layout)
        assert stamp is not None
        view._update_hover((stamp[0] + stamp[2]) / 2.0, (stamp[1] + stamp[3]) / 2.0)
        assert view._hovering_stamp is True
        assert view.cursor().shape() == Qt.CursorShape.OpenHandCursor
        view._update_hover(0.0, 0.0)
        assert view._hovering_stamp is False
        assert view.cursor().shape() != Qt.CursorShape.OpenHandCursor


# ---------------------------------------------------------------------------
# PositionPreviewDialog
# ---------------------------------------------------------------------------


class TestPositionPreviewDialogWiring:
    def _make_dialog(self, **overrides) -> PositionPreviewDialog:
        kwargs = {
            "parent": None,
            "pdf_path": Path("sample.pdf"),
            "page_spec": "last",
            "template_name": "default",
            "width_mm": 50.0,
            "height_mm": 20.0,
            "initial_position": None,
            "on_apply": Mock(),
            "on_cancel": Mock(),
            "file_count": 1,
        }
        kwargs.update(overrides)
        return PositionPreviewDialog(**kwargs)

    def test_constructs_and_wires_children(self, qapp):
        initial = CustomPosition(0.25, 0.75)
        apply_cb = Mock()
        cancel_cb = Mock()
        dialog = self._make_dialog(
            initial_position=initial,
            on_apply=apply_cb,
            on_cancel=cancel_cb,
            file_count=3,
        )
        assert dialog.windowTitle() == "Choose Signature Position"
        assert dialog.isModal()
        assert dialog.placement_view is dialog._view
        assert dialog.placement_view._stamp_width_mm == 50.0
        assert dialog.placement_view._stamp_height_mm == 20.0
        assert dialog.placement_view.get_position() == initial
        assert dialog.apply_button.isEnabled() is False
        assert dialog.apply_button.objectName() == "primaryButton"
        assert dialog.cancel_button.objectName() == "ghostButton"
        assert "25%" in dialog.readout_label.text()
        assert "75%" in dialog.readout_label.text()
        assert "sample.pdf" in dialog.file_label.text()
        assert "3" in dialog.file_label.text()
        assert "Click or drag the stamp" in dialog.hint_label.text()
        assert "1 mm" in dialog.hint_label.text()
        assert dialog.loading_label.isHidden()
        assert dialog.error_label.isHidden()
        assert dialog.page_label.text() == "Loading page..."
        assert dialog.title_label is dialog.header.title_label
        assert dialog.title_label.text() == "Choose Signature Position"
        assert dialog.canvas_card.objectName() == "cardSurface"
        assert dialog.readout_label.objectName() == "infoPill"
        assert dialog.canvas_card.graphicsEffect() is not None

        dialog.placement_view.position_changed.emit(CustomPosition(0.4, 0.6))
        assert "40%" in dialog.readout_label.text()
        assert "60%" in dialog.readout_label.text()
        cancel_cb.assert_not_called()
        apply_cb.assert_not_called()

    def test_theme_icons_and_error_banner(self, qapp):
        dialog = self._make_dialog()
        try:
            assert not dialog.apply_button.icon().isNull()
            assert not dialog.cancel_button.icon().isNull()
            assert dialog.page_label.objectName() == "infoPill"
            assert dialog.error_banner.objectName() == "banner"
            assert dialog.error_banner.property("status") == "error"
            assert dialog.error_banner.isHidden()
            assert dialog.error_label.isHidden()
            assert dialog.error_label.objectName() == "errorText"
            assert dialog.placement_view.focusPolicy() == Qt.FocusPolicy.StrongFocus
        finally:
            dialog.deleteLater()

    def test_cancel_apply_and_close_callbacks_guard_once(self, qapp):
        apply_cb = Mock()
        cancel_cb = Mock()
        dialog = self._make_dialog(on_apply=apply_cb, on_cancel=cancel_cb)

        # Not ready: apply does nothing.
        dialog._handle_apply()
        apply_cb.assert_not_called()

        dialog._state = "error"
        dialog._handle_apply()
        apply_cb.assert_not_called()

        dialog._state = "ready"
        dialog._error_message = None
        expected = CustomPosition(0.3, 0.6)
        dialog.placement_view.set_position(expected)
        dialog._handle_apply()
        apply_cb.assert_called_once_with(expected)
        assert dialog.result() == QDialog.DialogCode.Accepted

        dialog._handle_apply()
        apply_cb.assert_called_once_with(expected)
        dialog.reject()
        dialog._handle_cancel()
        cancel_cb.assert_not_called()

        cancel_cb2 = Mock()
        dialog2 = self._make_dialog(on_apply=Mock(), on_cancel=cancel_cb2)
        dialog2._handle_cancel()
        cancel_cb2.assert_called_once_with()
        assert dialog2.result() == QDialog.DialogCode.Rejected
        dialog2._handle_cancel()
        dialog2.reject()
        cancel_cb2.assert_called_once_with()

        cancel_cb3 = Mock()
        dialog3 = self._make_dialog(on_apply=Mock(), on_cancel=cancel_cb3)
        event = QCloseEvent()
        dialog3.closeEvent(event)
        cancel_cb3.assert_called_once_with()
        dialog3._handle_cancel()
        cancel_cb3.assert_called_once_with()

    def test_handles_missing_callbacks(self, qapp):
        dialog = self._make_dialog(on_apply=None, on_cancel=None)
        dialog._handle_cancel()
        assert dialog.result() == QDialog.DialogCode.Rejected

        apply_dialog = self._make_dialog(on_apply=None, on_cancel=None)
        apply_dialog._state = "ready"
        apply_dialog._error_message = None
        apply_dialog.placement_view.set_position(CustomPosition(0.5, 0.5))
        apply_dialog._handle_apply()
        assert apply_dialog.result() == QDialog.DialogCode.Accepted

    def test_multipage_preview_shows_visual_copy_warning(self, qapp):
        dialog = self._make_dialog(page_spec="all")
        try:
            dialog._load_page = lambda *_args, **_kwargs: None
            dialog._begin_page(dialog._generation, 0, 3)
            assert not dialog.visual_copy_warning.isHidden()
            assert "visual-only" in dialog.visual_copy_warning.text().lower()
        finally:
            dialog.deleteLater()

        single_dialog = self._make_dialog(page_spec="last")
        try:
            single_dialog._load_page = lambda *_args, **_kwargs: None
            single_dialog._begin_page(single_dialog._generation, 2, 3)
            assert single_dialog.visual_copy_warning.isHidden()
        finally:
            single_dialog.deleteLater()

    def test_get_position_and_position_property(self, qapp):
        initial = CustomPosition(0.2, 0.3)
        dialog = self._make_dialog(initial_position=initial)
        assert dialog.get_position() == initial
        assert dialog.position == initial
        chosen = CustomPosition(0.7, 0.8)
        dialog.placement_view.set_position(chosen)
        assert dialog.get_position() == chosen
        assert dialog.position == chosen


class TestPositionPreviewDialogAsync:
    def test_loads_real_pdf_navigates_and_applies(self, qapp, two_page_pdf):
        applied: list[CustomPosition] = []
        cancelled: list[bool] = []
        dialog = PositionPreviewDialog(
            parent=None,
            pdf_path=two_page_pdf,
            page_spec="last",
            template_name="",
            width_mm=50.0,
            height_mm=20.0,
            initial_position=CustomPosition(0.25, 0.75),
            on_apply=applied.append,
            on_cancel=lambda: cancelled.append(True),
            file_count=1,
        )
        try:
            dialog.show()
            _wait_until(
                qapp,
                lambda: dialog._state == "ready" and not dialog._tasks,
            )
            assert dialog._page_index == 1
            assert dialog._total_pages == 2
            assert dialog.page_label.text() == "Page 2 of 2"
            assert dialog.apply_button.isEnabled()
            assert dialog.loading_label.isHidden()
            assert dialog.error_label.isHidden()
            assert dialog.prev_button.isEnabled()
            assert not dialog.next_button.isEnabled()

            view = dialog.placement_view
            assert view._page_image is not None
            assert not view._page_image.isNull()
            assert view._display_width == pytest.approx(400.0)
            assert view._display_height == pytest.approx(500.0)
            assert "25%" in dialog.readout_label.text()
            assert "75%" in dialog.readout_label.text()

            dialog.prev_button.click()
            _wait_until(
                qapp,
                lambda: dialog._state == "ready" and dialog._page_index == 0 and not dialog._tasks,
            )
            assert dialog.page_label.text() == "Page 1 of 2"
            assert not dialog.prev_button.isEnabled()
            assert dialog.next_button.isEnabled()

            view.page_requested.emit(1)
            _wait_until(
                qapp,
                lambda: dialog._state == "ready" and dialog._page_index == 1 and not dialog._tasks,
            )
            assert dialog.page_label.text() == "Page 2 of 2"

            chosen = CustomPosition(0.4, 0.6)
            view.set_position(chosen)
            dialog.apply_button.click()
            qapp.processEvents()
            assert applied == [chosen]
            assert cancelled == []
            assert dialog.result() == QDialog.DialogCode.Accepted

            dialog._handle_apply()
            dialog.reject()
            qapp.processEvents()
            assert applied == [chosen]
            assert cancelled == []
        finally:
            if dialog.isVisible():
                dialog.close()

    def test_handles_corrupt_pdf_inline(self, qapp, corrupt_pdf):
        cancelled: list[bool] = []
        applied: list[CustomPosition] = []
        dialog = PositionPreviewDialog(
            parent=None,
            pdf_path=corrupt_pdf,
            page_spec="last",
            template_name="",
            width_mm=50.0,
            height_mm=20.0,
            on_apply=applied.append,
            on_cancel=lambda: cancelled.append(True),
        )
        try:
            dialog.show()
            _wait_until(
                qapp,
                lambda: dialog._state == "error" and not dialog._tasks,
            )
            assert not dialog.error_label.isHidden()
            assert not dialog.error_banner.isHidden()
            assert dialog.error_label.text() == format_preview_error(PdfPreviewError("corrupt"))
            assert not dialog.apply_button.isEnabled()
            assert dialog.loading_label.isHidden()
            assert dialog.page_label.text() == "Page unavailable"
            assert dialog.placement_view._page_image is None
            dialog._handle_apply()
            assert applied == []
        finally:
            dialog.close()
            qapp.processEvents()
        assert cancelled == [True]

    def test_worker_render_error_clears_stale_page(self, qapp, monkeypatch):
        monkeypatch.setattr(
            dialog_mod,
            "determine_preview_page",
            lambda path, spec, password=None: (0, 2),
        )

        def fake_render(_path, page_index, max_width_px, max_height_px, password=None):
            if page_index == 1:
                raise PdfPreviewError("corrupt")
            return _rendered_page(0)

        monkeypatch.setattr(dialog_mod, "render_pdf_page", fake_render)
        monkeypatch.setattr(dialog_mod, "render_template_qimage", lambda *a, **k: None)

        dialog = PositionPreviewDialog(
            parent=None,
            pdf_path=Path("sample.pdf"),
            page_spec="first",
            template_name="default",
            width_mm=50.0,
            height_mm=20.0,
        )
        try:
            dialog.show()
            _wait_until(
                qapp,
                lambda: dialog._state == "ready" and not dialog._tasks,
            )
            assert dialog.placement_view._page_image is not None

            dialog.next_button.click()
            _wait_until(
                qapp,
                lambda: dialog._state == "error" and not dialog._tasks,
            )
            assert dialog._page_index == 1
            assert dialog.error_label.text() == format_preview_error(PdfPreviewError("corrupt"))
            assert not dialog.apply_button.isEnabled()
            assert dialog.placement_view._page_image is None
            assert dialog.page_label.text() == "Page 2 of 2"
        finally:
            dialog.close()
            qapp.processEvents()

    def test_async_template_preview_is_applied(self, qapp, monkeypatch):
        monkeypatch.setattr(
            dialog_mod,
            "determine_preview_page",
            lambda path, spec, password=None: (0, 1),
        )
        monkeypatch.setattr(dialog_mod, "render_pdf_page", lambda *a, **k: _rendered_page(0))
        template_image = QImage(8, 4, QImage.Format.Format_RGB32)
        template_image.fill(QColor(10, 20, 30))
        monkeypatch.setattr(
            dialog_mod,
            "render_template_qimage",
            lambda name, width_px=240: template_image,
        )
        dialog = PositionPreviewDialog(
            parent=None,
            pdf_path=Path("sample.pdf"),
            page_spec="last",
            template_name="default",
            width_mm=50.0,
            height_mm=20.0,
        )
        try:
            dialog.show()
            _wait_until(
                qapp,
                lambda: dialog._state == "ready" and not dialog._tasks,
            )
            assert dialog._template_image is template_image
            assert dialog.placement_view._template_image is template_image
        finally:
            dialog.close()
            qapp.processEvents()

    def test_discards_stale_callbacks_and_blocks_apply_until_ready(self, qapp):
        apply_cb = Mock()
        cancel_cb = Mock()
        dialog = PositionPreviewDialog(
            parent=None,
            pdf_path=Path("sample.pdf"),
            page_spec="last",
            template_name="default",
            width_mm=50.0,
            height_mm=20.0,
            on_apply=apply_cb,
            on_cancel=cancel_cb,
        )
        dialog._state = "loading"
        dialog._generation = 5
        assert dialog._apply_rendered_page(4, _rendered_page(0)) is False
        assert dialog._state == "loading"
        assert not dialog._handle_error(4, PdfPreviewError("encrypted"))
        assert dialog.error_label.isHidden()
        dialog._handle_apply()
        apply_cb.assert_not_called()
        dialog._state = "error"
        dialog._handle_apply()
        apply_cb.assert_not_called()

    def test_sync_template_load_helper(self, qapp, monkeypatch):
        template_image = QImage(6, 3, QImage.Format.Format_RGB32)
        monkeypatch.setattr(
            dialog_mod,
            "render_template_qimage",
            lambda name, width_px=240: template_image,
        )
        dialog = PositionPreviewDialog(
            parent=None,
            pdf_path=Path("sample.pdf"),
            page_spec="last",
            template_name="default",
            width_mm=50.0,
            height_mm=20.0,
        )
        result = dialog._load_template_preview()
        assert result is template_image
        assert dialog._template_image is template_image
        assert dialog.placement_view._template_image is template_image
        assert dialog._apply_template_image(None) is True
        assert dialog.placement_view._template_image is None
        assert dialog._closed is False

    def test_encrypted_pdf_renders_with_password_and_reports_wrong_password(
        self, qapp, encrypted_pdf
    ):
        dialog = PositionPreviewDialog(
            parent=None,
            pdf_path=encrypted_pdf,
            page_spec="last",
            template_name="",
            width_mm=50.0,
            height_mm=20.0,
            password=USER_SECRET,
        )
        try:
            dialog.show()
            _wait_until(
                qapp,
                lambda: dialog._state == "ready" and not dialog._tasks,
            )
            assert dialog.placement_view._page_image is not None
            assert dialog.error_label.isHidden()
        finally:
            dialog.close()
            qapp.processEvents()
        assert dialog._password is None

        wrong = PositionPreviewDialog(
            parent=None,
            pdf_path=encrypted_pdf,
            page_spec="last",
            template_name="",
            width_mm=50.0,
            height_mm=20.0,
            password=WRONG_SECRET,
        )
        try:
            wrong.show()
            _wait_until(
                qapp,
                lambda: wrong._state == "error" and not wrong._tasks,
            )
            assert wrong.error_label.text() == format_preview_error(
                PdfPreviewError("password_incorrect")
            )
            assert "incorrect" in wrong.error_label.text().lower()
            assert not wrong.apply_button.isEnabled()
        finally:
            wrong.close()
            qapp.processEvents()
        assert wrong._password is None

    def test_pdf_preview_module_render_error_type(self):
        assert issubclass(PdfPreviewError, Exception)
        assert pdf_preview.PdfPreviewError is PdfPreviewError


def test_render_template_qimage_overlays_preview_qr_only_for_plain_templates(qapp):
    base = render_template_qimage("minimal", width_px=240)
    left = render_template_qimage("minimal", width_px=240, qr_enabled=True, qr_position="left")
    right = render_template_qimage("minimal", width_px=240, qr_enabled=True, qr_position="right")
    with_qr = render_template_qimage("with_qr", width_px=240, qr_enabled=True)
    with_qr_off = render_template_qimage("with_qr", width_px=240, qr_enabled=False)

    assert base is not None and left is not None and right is not None
    assert with_qr is not None and with_qr_off is not None
    assert bytes(left.constBits()) != bytes(base.constBits())
    assert bytes(right.constBits()) != bytes(left.constBits())
    assert bytes(with_qr.constBits()) == bytes(with_qr_off.constBits())


def test_position_preview_dialog_passes_qr_options_to_template_preview(qapp, monkeypatch):
    template_image = QImage(10, 5, QImage.Format.Format_RGB32)
    captured: dict[str, object] = {}

    def fake_render_template_qimage(name, width_px=240, **kwargs):
        captured.update({"name": name, "width_px": width_px, **kwargs})
        return template_image

    monkeypatch.setattr(dialog_mod, "render_template_qimage", fake_render_template_qimage)
    dialog = PositionPreviewDialog(
        parent=None,
        pdf_path=Path("sample.pdf"),
        page_spec="last",
        template_name="minimal",
        width_mm=50.0,
        height_mm=20.0,
        qr_enabled=True,
        qr_position="right",
    )
    try:
        assert dialog._load_template_preview() is template_image
        assert captured == {
            "name": "minimal",
            "width_px": 240,
            "qr_enabled": True,
            "qr_position": "right",
        }
    finally:
        dialog.close()
        qapp.processEvents()
