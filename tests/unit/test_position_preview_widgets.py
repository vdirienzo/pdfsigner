"""Tests for the interactive placement widget and position preview dialog."""

# GTK mocks must be installed before any gi import.
# isort: skip_file
from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
from PIL import Image

import tests.unit.conftest_gui  # noqa: F401  # Install GTK mocks before GUI imports
from gi.repository import GdkPixbuf, GLib, Gtk

from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    clamp_custom_position,
)
from pdfsigner.ui.pdf_preview import PdfPreviewError, RenderedPage

MM_TO_PT = 72.0 / 25.4


def _real_instance(cls, *args, **kwargs):
    """Instantiate a widget-backed class with mocked GTK methods.

    ``conftest_gui`` makes GTK base classes return ``MagicMock`` instances on
    normal construction, which bypasses Python ``__init__``. Creating an
    instance via ``object.__new__`` lets us exercise the real methods while
    ``GtkBase.__getattr__`` supplies mocked GTK calls.
    """
    instance = object.__new__(cls)
    cls.__init__(instance, *args, **kwargs)
    return instance


class _SyncThread:
    """Thread stand-in that runs the target synchronously on ``start()``."""

    created: list[_SyncThread] = []

    def __init__(self, target=None, args=(), kwargs=None, daemon=None, **extra):
        self.target = target
        self.args = args
        self.kwargs = kwargs or {}
        self.daemon = daemon
        _SyncThread.created.append(self)

    def start(self) -> None:
        if self.target is not None:
            self.target(*self.args, **self.kwargs)


@pytest.fixture
def placement_view():
    from pdfsigner.ui.widgets.pdf_placement_view import PdfPlacementView

    changes: list[CustomPosition] = []
    page_requests: list[int] = []
    view = _real_instance(
        PdfPlacementView,
        on_position_changed=changes.append,
        on_page_requested=page_requests.append,
    )
    return view, changes, page_requests


@pytest.fixture
def dialog_env(monkeypatch):
    from pdfsigner.ui.dialogs import position_preview_dialog as mod

    _SyncThread.created.clear()
    monkeypatch.setattr(mod, "Thread", _SyncThread)
    view_instances: list[object] = []

    class FakePlacementView:
        def __init__(self, on_position_changed=None, on_page_requested=None):
            self.on_position_changed = on_position_changed
            self.on_page_requested = on_page_requested
            self.position = CustomPosition(0.5, 0.5)
            self.calls: list[tuple[object, ...]] = []
            view_instances.append(self)

        def set_stamp_size(self, width_mm, height_mm):
            self.calls.append(("stamp_size", width_mm, height_mm))

        def set_position(self, position):
            self.position = position
            self.calls.append(("set_position", position))

        def set_page(self, pixbuf, display_width, display_height):
            self.calls.append(("set_page", pixbuf, display_width, display_height))

        def clear_page(self):
            self.calls.append(("clear_page",))

        def set_template_image(self, pixbuf):
            self.calls.append(("template", pixbuf))

        def get_position(self):
            return self.position

        def set_hexpand(self, value):
            self.calls.append(("hexpand", value))

        def set_vexpand(self, value):
            self.calls.append(("vexpand", value))

        def set_size_request(self, width, height):
            self.calls.append(("size_request", width, height))

    monkeypatch.setattr(mod, "PdfPlacementView", FakePlacementView)
    return SimpleNamespace(mod=mod, view_instances=view_instances, threads=_SyncThread.created)


def _make_dialog(env, **overrides):
    kwargs = {
        "parent": MagicMock(),
        "pdf_path": Path("sample.pdf"),
        "page_spec": "last",
        "template_name": "default",
        "width_mm": 50.0,
        "height_mm": 20.0,
        "initial_position": None,
        "on_apply": MagicMock(),
        "on_cancel": MagicMock(),
        "file_count": 1,
    }
    kwargs.update(overrides)
    dialog = _real_instance(env.mod.PositionPreviewDialog, **kwargs)
    return dialog, env.view_instances[-1]


def _rendered_page(
    page_index: int = 0,
    display_width: float = 595.0,
    display_height: float = 842.0,
):
    return RenderedPage(
        page_index=page_index,
        width_px=60,
        height_px=84,
        stride=180,
        samples=b"\x00" * (180 * 84),
        display_width=display_width,
        display_height=display_height,
    )


# ---------------------------------------------------------------------------
# PdfPlacementView tests
# ---------------------------------------------------------------------------


class TestPdfPlacementView:
    def test_constructs_with_controllers_and_accessible_props(self, placement_view):
        view, changes, page_requests = placement_view

        assert view.set_draw_func.called
        assert view.set_draw_func.call_args.args[0] == view._on_draw
        assert view.set_focusable.call_args_list[-1].args == (True,)
        assert view.add_controller.call_count >= 4

        assert view._click_controller is not None
        assert "pressed" in [call.args[0] for call in view._click_controller.connect.call_args_list]
        assert view._drag_controller is not None
        drag_signals = [call.args[0] for call in view._drag_controller.connect.call_args_list]
        assert "drag-begin" in drag_signals
        assert "drag-update" in drag_signals
        assert "drag-end" in drag_signals
        assert view._key_controller is not None
        assert "key-pressed" in [
            call.args[0] for call in view._key_controller.connect.call_args_list
        ]
        assert view._focus_controller is not None
        assert view._motion_controller is not None

        props_values = view.update_property.call_args_list[0].args
        props, values = props_values
        assert Gtk.AccessibleProperty.LABEL in props
        assert Gtk.AccessibleProperty.DESCRIPTION in props
        assert all(isinstance(value, str) and value for value in values)

        view.set_page(MagicMock(), 595.0, 842.0)
        view.set_stamp_size(50.0, 20.0)
        view.set_position(CustomPosition(0.2, 0.3))

        assert view.get_position() == CustomPosition(0.2, 0.3)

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

    def test_click_drag_keyboard_and_page_requests(self, placement_view):
        view, changes, page_requests = placement_view
        from pdfsigner.ui.widgets import pdf_placement_view as mod

        view.set_page(MagicMock(), 400.0, 400.0)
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
        stamp = view._stamp_canvas_rect(layout)
        start_x = stamp[0] + 10.0
        start_y = stamp[1] + 8.0
        assert view._drag_begin(start_x, start_y) is True
        assert view._dragging is True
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
        assert view._handle_key(mod._KEY_LEFT, False) is True
        assert view.get_position().x == pytest.approx(0.5 - dx)
        assert view.get_position().y == pytest.approx(0.5)
        assert changes[-1] == view.get_position()

        view.set_position(CustomPosition(0.5, 0.5))
        changes.clear()
        assert view._handle_key(mod._KEY_UP, False) is True
        assert view.get_position().y == pytest.approx(0.5 - dx)

        view.set_position(CustomPosition(0.5, 0.5))
        changes.clear()
        assert view._handle_key(mod._KEY_RIGHT, True) is True
        assert view.get_position().x == pytest.approx(0.5 + large_dx)

        # Movement is clamped by geometry; no callback when clamped in place.
        view.set_position(CustomPosition(0.0, 0.5))
        changes.clear()
        assert view._handle_key(mod._KEY_LEFT, False) is True
        assert changes == []

        assert view._handle_key(999999, False) is False

        assert view._handle_key(mod._KEY_PAGE_UP, False) is True
        assert view._handle_key(mod._KEY_PAGE_DOWN, False) is True
        assert page_requests == [-1, 1]

    def test_draws_page_template_or_neutral_outline(self, placement_view):
        view, _, _ = placement_view
        cr = MagicMock()
        view._on_draw(view, cr, 440, 440)
        assert cr.paint.called

        page_pixbuf = SimpleNamespace(get_width=lambda: 200, get_height=lambda: 282)
        template_pixbuf = SimpleNamespace(get_width=lambda: 200, get_height=lambda: 80)
        view.set_page(page_pixbuf, 400.0, 564.0)
        view.set_stamp_size(20.0, 10.0)
        view.set_position(CustomPosition(0.5, 0.5))

        view.set_template_image(template_pixbuf)
        cr_with_template = MagicMock()
        view._on_draw(view, cr_with_template, 440, 440)
        assert cr_with_template.paint.called
        assert cr_with_template.stroke.called

        view.set_template_image(None)
        cr_without_template = MagicMock()
        view._on_draw(view, cr_without_template, 440, 440)
        assert cr_without_template.stroke.called

    def test_page_load_clamps_existing_position(self, placement_view):
        view, _, _ = placement_view
        view.set_stamp_size(50.0, 20.0)
        view.set_position(CustomPosition(1.0, 1.0))
        view.set_page(MagicMock(), 400.0, 400.0)
        clamped = view.get_position()
        expected = clamp_custom_position(
            CustomPosition(1.0, 1.0),
            400.0,
            400.0,
            50.0 * MM_TO_PT,
            20.0 * MM_TO_PT,
        )
        assert clamped == expected

    def test_clear_page_resets_rendered_page_state(self, placement_view):
        view, _, _ = placement_view
        view.set_stamp_size(50.0, 20.0)
        view.set_page(MagicMock(), 400.0, 564.0)
        view.clear_page()

        assert view._page_pixbuf is None
        assert view._display_width == 0.0
        assert view._display_height == 0.0
        assert view._layout is None


# ---------------------------------------------------------------------------
# PositionPreviewDialog tests
# ---------------------------------------------------------------------------


class TestPositionPreviewDialogWiring:
    def test_constructs_and_wires_children(self, dialog_env):
        apply_cb = MagicMock()
        cancel_cb = MagicMock()
        initial = CustomPosition(0.25, 0.75)
        dialog, view = _make_dialog(
            dialog_env,
            initial_position=initial,
            on_apply=apply_cb,
            on_cancel=cancel_cb,
            file_count=3,
        )

        assert view.on_position_changed == dialog._on_position_changed
        assert view.on_page_requested == dialog._handle_page_requested
        assert ("stamp_size", 50.0, 20.0) in view.calls
        assert ("set_position", initial) in view.calls

        assert dialog.apply_button.connect.called
        assert "clicked" in [call.args[0] for call in dialog.apply_button.connect.call_args_list]
        assert dialog.apply_button.set_sensitive.call_args_list[-1].args == (False,)
        assert dialog.cancel_button.connect.called
        assert dialog.prev_button.connect.called
        assert dialog.next_button.connect.called

        connected_signals = [call.args[0] for call in dialog.connect.call_args_list]
        assert "map" in connected_signals
        assert "close-request" in connected_signals

        readout = dialog.readout_label.set_label.call_args.args[0]
        assert "25%" in readout
        assert "75%" in readout

        file_text = dialog.file_label.set_label.call_args.args[0]
        assert "sample.pdf" in file_text
        assert "3" in file_text

        dialog._view.on_position_changed(CustomPosition(0.4, 0.6))
        readout = dialog.readout_label.set_label.call_args.args[0]
        assert "40%" in readout
        assert "60%" in readout

    def test_dynamic_labels_do_not_shadow_accessible_name(self, dialog_env):
        dialog, _ = _make_dialog(dialog_env)
        for label in (
            dialog.file_label,
            dialog.page_label,
            dialog.error_label,
            dialog.readout_label,
        ):
            props = [prop for call in label.update_property.call_args_list for prop in call.args[0]]
            assert Gtk.AccessibleProperty.LABEL not in props
            assert Gtk.AccessibleProperty.DESCRIPTION in props

    def test_cancel_apply_callbacks_guard(self, dialog_env):
        apply_cb = MagicMock()
        cancel_cb = MagicMock()
        dialog, view = _make_dialog(dialog_env, on_apply=apply_cb, on_cancel=cancel_cb)
        close_mock = dialog.close

        # Loading / idle / error states never call apply.
        dialog._handle_apply()
        apply_cb.assert_not_called()
        dialog._state = "error"
        dialog._handle_apply()
        apply_cb.assert_not_called()
        close_mock.assert_not_called()

        dialog._state = "ready"
        expected = CustomPosition(0.3, 0.6)
        view.position = expected
        dialog._handle_apply()
        apply_cb.assert_called_once_with(expected)
        close_mock.assert_called_once_with()

        # Second apply does not fire again; close/cancel after apply is silent.
        dialog._handle_apply()
        apply_cb.assert_called_once_with(expected)
        assert dialog._on_close_request(dialog) is False
        dialog._handle_cancel()
        cancel_cb.assert_not_called()

        # Cancel and close-request call on_cancel once.
        cancel_cb2 = MagicMock()
        dialog2, _ = _make_dialog(dialog_env, on_apply=MagicMock(), on_cancel=cancel_cb2)
        dialog2._handle_cancel()
        cancel_cb2.assert_called_once_with()
        assert dialog2.close.call_count == 1
        dialog2._handle_cancel()
        dialog2._on_close_request(dialog2)
        cancel_cb2.assert_called_once_with()

        cancel_cb3 = MagicMock()
        dialog3, _ = _make_dialog(dialog_env, on_cancel=cancel_cb3)
        assert dialog3._on_close_request(dialog3) is False
        cancel_cb3.assert_called_once_with()
        dialog3._handle_cancel()
        cancel_cb3.assert_called_once_with()

    def test_handles_missing_callbacks(self, dialog_env):
        dialog, _ = _make_dialog(dialog_env, on_apply=None, on_cancel=None)
        assert dialog._on_close_request(dialog) is False

        cancel_dialog, _ = _make_dialog(dialog_env, on_apply=None, on_cancel=None)
        cancel_dialog._handle_cancel()
        assert cancel_dialog.close.call_count == 1

        apply_dialog, apply_view = _make_dialog(dialog_env, on_apply=None, on_cancel=None)
        apply_dialog._state = "ready"
        apply_view.position = CustomPosition(0.5, 0.5)
        apply_dialog._handle_apply()
        assert apply_dialog.close.call_count == 1


class TestPositionPreviewDialogRendering:
    def test_renders_selected_page_and_navigates(self, dialog_env, monkeypatch):
        mod = dialog_env.mod
        calls: list[tuple[object, int, int, int]] = []
        determine_calls: list[tuple[object, str]] = []

        def fake_determine(pdf_path, page_spec):
            determine_calls.append((pdf_path, page_spec))
            return (2, 3)

        def fake_render(pdf_path, page_index, max_width_px, max_height_px):
            calls.append((pdf_path, page_index, max_width_px, max_height_px))
            display_width = 500.0 if page_index == 1 else 595.0
            return _rendered_page(page_index, display_width=display_width)

        monkeypatch.setattr(mod, "determine_preview_page", fake_determine)
        monkeypatch.setattr(mod, "render_pdf_page", fake_render)
        monkeypatch.setattr(mod, "create_template_pixbuf", lambda *a, **k: None)
        monkeypatch.setattr(
            mod,
            "create_page_pixbuf",
            lambda rendered: ("pixbuf", rendered.page_index),
        )

        dialog, view = _make_dialog(dialog_env, page_spec="last", template_name="default")

        dialog._on_map(dialog)

        assert determine_calls == [(Path("sample.pdf"), "last")]
        assert len(calls) == 1
        assert calls[0][0] == Path("sample.pdf")
        assert calls[0][1] == 2
        assert calls[0][2] > 0
        assert calls[0][3] > 0
        assert ("set_page", ("pixbuf", 2), 595.0, 842.0) in view.calls
        assert dialog._state == "ready"
        assert dialog._page_index == 2
        assert dialog._total_pages == 3
        assert dialog.page_label.set_label.call_args.args[0] == "Page 3 of 3"
        assert dialog.apply_button.set_sensitive.call_args.args == (True,)
        assert dialog.loading_label.set_visible.call_args.args == (False,)
        assert dialog.error_label.set_visible.call_args.args == (False,)
        assert dialog.prev_button.set_sensitive.call_args.args == (True,)
        assert dialog.next_button.set_sensitive.call_args.args == (False,)

        # Page navigation via the view callback.
        view.on_page_requested(-1)
        assert calls[-1][1] == 1
        assert ("set_page", ("pixbuf", 1), 500.0, 842.0) in view.calls
        assert dialog._page_index == 1
        assert dialog.page_label.set_label.call_args.args[0] == "Page 2 of 3"
        assert dialog.prev_button.set_sensitive.call_args.args == (True,)
        assert dialog.next_button.set_sensitive.call_args.args == (True,)

        # Navigating past the end is ignored.
        previous_render_count = len(calls)
        dialog._navigate(1)
        assert calls[-1][1] == 2
        dialog._navigate(1)
        assert len(calls) == previous_render_count + 1

        dialog._navigate(-1)
        dialog._navigate(-2)
        assert len(calls) == previous_render_count + 2
        assert calls[-1][1] == 1

    def test_discards_stale_render_and_error_callbacks(self, dialog_env):
        dialog, view = _make_dialog(dialog_env)
        dialog._state = "loading"
        dialog._generation = 5
        view.calls.clear()

        assert dialog._apply_rendered_page(4, _rendered_page(0)) is False
        assert not any(call[0] == "set_page" for call in view.calls)
        assert dialog._state == "loading"

        assert dialog._handle_error(4, PdfPreviewError("encrypted")) is False
        assert dialog._state == "loading"
        assert not dialog.error_label.set_label.called

    def test_close_request_cancels_and_discards_in_flight_callbacks(self, dialog_env):
        cancel_cb = MagicMock()
        dialog, view = _make_dialog(dialog_env, on_cancel=cancel_cb)
        dialog._state = "loading"
        dialog._generation = 3

        assert dialog._on_close_request(dialog) is False
        cancel_cb.assert_called_once_with()

        view.calls.clear()
        assert dialog._apply_rendered_page(3, _rendered_page(0)) is False
        assert dialog._apply_template_pixbuf(MagicMock()) is False
        assert dialog._handle_error(3, PdfPreviewError("corrupt")) is False
        assert view.calls == []

    def test_handles_preview_errors_inline(self, dialog_env, monkeypatch):
        mod = dialog_env.mod
        monkeypatch.setattr(mod, "create_template_pixbuf", lambda *a, **k: None)

        def fail_render(*args, **kwargs):
            raise PdfPreviewError("encrypted", "secret")

        monkeypatch.setattr(mod, "render_pdf_page", fail_render)
        apply_cb = MagicMock()
        dialog, view = _make_dialog(dialog_env, on_apply=apply_cb)

        dialog._load_page(0)

        assert dialog._state == "error"
        expected_message = mod.format_preview_error(PdfPreviewError("encrypted"))
        assert dialog.error_label.set_label.call_args.args[0] == expected_message
        assert dialog.error_label.set_visible.call_args.args == (True,)
        assert dialog.loading_label.set_visible.call_args.args == (False,)
        assert dialog.apply_button.set_sensitive.call_args.args == (False,)
        assert ("clear_page",) in view.calls
        dialog._handle_apply()
        apply_cb.assert_not_called()

    def test_navigation_error_clears_stale_page_image(self, dialog_env, monkeypatch):
        mod = dialog_env.mod
        monkeypatch.setattr(mod, "determine_preview_page", lambda *a: (0, 2))
        monkeypatch.setattr(mod, "create_template_pixbuf", lambda *a, **k: None)
        monkeypatch.setattr(
            mod,
            "create_page_pixbuf",
            lambda rendered: ("pixbuf", rendered.page_index),
        )

        def fake_render(_pdf_path, page_index, max_width_px, max_height_px):
            if page_index == 1:
                raise PdfPreviewError("corrupt")
            return _rendered_page(0)

        monkeypatch.setattr(mod, "render_pdf_page", fake_render)
        dialog, view = _make_dialog(dialog_env, page_spec="first")

        dialog._on_map(dialog)
        assert dialog._state == "ready"
        assert ("set_page", ("pixbuf", 0), 595.0, 842.0) in view.calls
        view.calls.clear()

        dialog._navigate(1)

        assert dialog._state == "error"
        assert ("clear_page",) in view.calls
        assert not any(call[0] == "set_page" for call in view.calls)
        assert dialog.page_label.set_label.call_args.args[0] == "Page 2 of 2"

    def test_handles_initial_page_determination_error(self, dialog_env, monkeypatch):
        mod = dialog_env.mod
        monkeypatch.setattr(mod, "create_template_pixbuf", lambda *a, **k: None)
        render_mock = MagicMock()
        monkeypatch.setattr(mod, "render_pdf_page", render_mock)

        def fail_determine(*args, **kwargs):
            raise PdfPreviewError("corrupt")

        monkeypatch.setattr(mod, "determine_preview_page", fail_determine)
        dialog, view = _make_dialog(dialog_env)

        dialog._on_map(dialog)

        assert dialog._state == "error"
        assert dialog.error_label.set_label.call_args.args[0] == mod.format_preview_error(
            PdfPreviewError("corrupt")
        )
        assert dialog.page_label.set_label.call_args.args[0] == "Page unavailable"
        render_mock.assert_not_called()
        assert not any(call[0] == "set_page" for call in view.calls)
        assert ("clear_page",) in view.calls

        # Mapping again after starting is a no-op.
        dialog._on_map(dialog)
        assert dialog.error_label.set_label.call_count == 1


class TestPositionPreviewDialogTemplate:
    def test_template_preview_fallback_when_render_fails(self, dialog_env, monkeypatch):
        mod = dialog_env.mod
        template = MagicMock()
        monkeypatch.setattr(mod, "load_template", lambda name: template)

        def fail_render(*args, **kwargs):
            raise RuntimeError("render failed")

        monkeypatch.setattr(mod, "render_preview", fail_render)
        assert mod.create_template_pixbuf("default") is None

        monkeypatch.setattr(mod, "load_template", lambda name: None)
        assert mod.create_template_pixbuf("missing") is None
        assert mod.create_template_pixbuf("") is None

        dialog, view = _make_dialog(dialog_env, template_name="default")
        view.calls.clear()
        assert dialog._load_template_preview() is None
        assert ("template", None) in view.calls

    def test_template_preview_builds_pixbuf_from_rendered_pil_image(self, monkeypatch):
        from pdfsigner.ui.dialogs import position_preview_dialog as mod

        template = MagicMock()
        monkeypatch.setattr(mod, "load_template", lambda name: template)
        image = Image.new("RGB", (40, 20), "white")
        render_calls: list[tuple[object, int, object]] = []

        def fake_render(template_arg, width_px=400, height_px=None, templates_dir=None):
            render_calls.append((template_arg, width_px, templates_dir))
            return image

        monkeypatch.setattr(mod, "render_preview", fake_render)
        GdkPixbuf.Pixbuf.new_from_bytes.reset_mock()
        GLib.Bytes.new.reset_mock()

        result = mod.create_template_pixbuf("default", width_px=120)

        assert render_calls
        assert render_calls[0][0] is template
        assert render_calls[0][1] == 120
        assert result is GdkPixbuf.Pixbuf.new_from_bytes.return_value
        assert GLib.Bytes.new.call_args.args[0] == image.tobytes()
        args = GdkPixbuf.Pixbuf.new_from_bytes.call_args.args
        assert args[1:] == (GdkPixbuf.Colorspace.RGB, False, 8, 40, 20, 120)

    def test_create_page_pixbuf_uses_rendered_bytes_and_stride(self):
        from pdfsigner.ui.dialogs import position_preview_dialog as mod

        rendered = _rendered_page(1)
        GdkPixbuf.Pixbuf.new_from_bytes.reset_mock()
        GLib.Bytes.new.reset_mock()

        pixbuf = mod.create_page_pixbuf(rendered)

        GLib.Bytes.new.assert_called_once_with(rendered.samples)
        assert pixbuf is GdkPixbuf.Pixbuf.new_from_bytes.return_value
        args = GdkPixbuf.Pixbuf.new_from_bytes.call_args.args
        assert args[1:] == (
            GdkPixbuf.Colorspace.RGB,
            False,
            8,
            rendered.width_px,
            rendered.height_px,
            rendered.stride,
        )


class TestPositionPreviewHelpers:
    def test_format_preview_error_for_all_kinds(self):
        from pdfsigner.ui.dialogs import position_preview_dialog as mod

        messages = {
            kind: mod.format_preview_error(PdfPreviewError(kind))
            for kind in ("encrypted", "corrupt", "unreadable", "out_of_range", "other")
        }
        assert messages["encrypted"]
        assert len(set(messages.values())) == len(messages)
        assert "page" in messages["out_of_range"].lower()

    def test_readout_and_scope_formatting(self):
        from pdfsigner.ui.dialogs import position_preview_dialog as mod

        readout = mod.format_position_readout(CustomPosition(0.25, 0.5))
        assert "25%" in readout
        assert "50%" in readout

        single = mod.format_scope_label("doc.pdf", 1)
        multiple = mod.format_scope_label("doc.pdf", 3)
        assert "doc.pdf" in single
        assert "doc.pdf" in multiple
        assert "3" in multiple
        assert single != multiple
