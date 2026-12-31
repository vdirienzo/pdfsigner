"""Interactive PDF page preview for choosing a custom signature position."""

from __future__ import annotations

import math
from collections.abc import Callable

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Gdk", "4.0")
from gi.repository import Gdk, GdkPixbuf, Gtk

from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    PageLayout,
    canvas_to_display_point,
    clamp_custom_position,
    display_to_canvas_rect,
    fit_page_in_canvas,
    fit_stamp_in_box,
    resolve_custom_display_rect,
)
from pdfsigner.i18n import _

MM_TO_PT = 72.0 / 25.4
NUDGE_STEP_MM = 1.0
NUDGE_LARGE_STEP_MM = 10.0
CANVAS_PADDING = 20.0

_KEY_LEFT = Gdk.KEY_Left
_KEY_RIGHT = Gdk.KEY_Right
_KEY_UP = Gdk.KEY_Up
_KEY_DOWN = Gdk.KEY_Down
_KEY_PAGE_UP = Gdk.KEY_Page_Up
_KEY_PAGE_DOWN = Gdk.KEY_Page_Down
_SHIFT_MASK = int(Gdk.ModifierType.SHIFT_MASK)


class PdfPlacementView(Gtk.DrawingArea):
    """Focusable page preview where the stamp can be clicked, dragged or nudged."""

    def __init__(
        self,
        on_position_changed: Callable[[CustomPosition], None] | None = None,
        on_page_requested: Callable[[int], None] | None = None,
    ) -> None:
        super().__init__()

        self._on_position_changed = on_position_changed
        self._on_page_requested = on_page_requested

        self._page_pixbuf: GdkPixbuf.Pixbuf | None = None
        self._template_pixbuf: GdkPixbuf.Pixbuf | None = None
        self._display_width = 0.0
        self._display_height = 0.0
        self._stamp_width_mm = 50.0
        self._stamp_height_mm = 20.0
        self._position = CustomPosition(0.5, 0.5)

        self._canvas_width = 0.0
        self._canvas_height = 0.0
        self._layout: PageLayout | None = None
        self._focused = False
        self._hovering_stamp = False
        self._dragging = False
        self._drag_start_canvas: tuple[float, float] | None = None
        self._drag_grab_offset: tuple[float, float] | None = None

        self.set_focusable(True)
        self.set_hexpand(True)
        self.set_vexpand(True)
        self.set_size_request(480, 360)
        self.set_draw_func(self._on_draw)
        # Imported lazily to avoid a package-level cycle between ui and gui.
        from pdfsigner.gui.a11y import set_accessible

        set_accessible(
            self,
            _("Signature placement preview"),
            self._accessible_description(),
        )

        self._click_controller = Gtk.GestureClick()
        self._click_controller.set_button(1)
        self._click_controller.connect("pressed", self._on_click_pressed)
        self.add_controller(self._click_controller)

        self._drag_controller = Gtk.GestureDrag()
        self._drag_controller.set_button(1)
        self._drag_controller.connect("drag-begin", self._on_drag_begin)
        self._drag_controller.connect("drag-update", self._on_drag_update)
        self._drag_controller.connect("drag-end", self._on_drag_end)
        self.add_controller(self._drag_controller)

        self._key_controller = Gtk.EventControllerKey()
        self._key_controller.connect("key-pressed", self._on_key_pressed)
        self.add_controller(self._key_controller)

        self._focus_controller = Gtk.EventControllerFocus()
        self._focus_controller.connect("enter", self._on_focus_enter)
        self._focus_controller.connect("leave", self._on_focus_leave)
        self.add_controller(self._focus_controller)

        self._motion_controller = Gtk.EventControllerMotion()
        self._motion_controller.connect("motion", self._on_motion)
        self._motion_controller.connect("leave", self._on_motion_leave)
        self.add_controller(self._motion_controller)

    # -- Public interface -------------------------------------------------

    def set_page(
        self,
        pixbuf: GdkPixbuf.Pixbuf,
        display_width: float,
        display_height: float,
    ) -> None:
        """Set the rendered page image and its displayed size in PDF points."""
        if not _is_positive_finite(display_width) or not _is_positive_finite(display_height):
            raise ValueError("page display dimensions must be positive and finite")
        self._page_pixbuf = pixbuf
        self._display_width = float(display_width)
        self._display_height = float(display_height)
        self._layout = None
        self._set_position(self._position, notify=False)
        self._refresh_drawing()

    def clear_page(self) -> None:
        """Clear the rendered page image while keeping the stamp position."""
        self._page_pixbuf = None
        self._display_width = 0.0
        self._display_height = 0.0
        self._layout = None
        self._refresh_drawing()

    def set_stamp_size(self, width_mm: float, height_mm: float) -> None:
        """Set the stamp field size in millimetres."""
        if not _is_positive_finite(width_mm) or not _is_positive_finite(height_mm):
            raise ValueError("stamp dimensions must be positive and finite")
        self._stamp_width_mm = float(width_mm)
        self._stamp_height_mm = float(height_mm)
        self._set_position(self._position, notify=False)
        self._refresh_drawing()

    def set_template_image(self, pixbuf: GdkPixbuf.Pixbuf | None) -> None:
        """Set the optional stamp template preview image."""
        self._template_pixbuf = pixbuf
        self.queue_draw()

    def set_position(self, position: CustomPosition) -> None:
        """Set the normalized stamp center without emitting a change callback."""
        if not isinstance(position, CustomPosition):
            raise TypeError("position must be a CustomPosition")
        self._set_position(position, notify=False)

    def get_position(self) -> CustomPosition:
        """Return the current clamped normalized stamp center."""
        return self._position

    # -- Geometry and state helpers --------------------------------------

    def _stamp_size_points(self) -> tuple[float, float]:
        return (
            self._stamp_width_mm * MM_TO_PT,
            self._stamp_height_mm * MM_TO_PT,
        )

    def _has_page(self) -> bool:
        return self._display_width > 0.0 and self._display_height > 0.0

    def _clamped(self, position: CustomPosition) -> CustomPosition:
        if not self._has_page():
            return position
        stamp_width, stamp_height = self._stamp_size_points()
        return clamp_custom_position(
            position,
            self._display_width,
            self._display_height,
            stamp_width,
            stamp_height,
        )

    def _set_position(self, position: CustomPosition, *, notify: bool) -> None:
        clamped = self._clamped(position)
        changed = clamped != self._position
        self._position = clamped
        if changed:
            self._update_accessible_description()
            self.queue_draw()
            if notify and self._on_position_changed is not None:
                self._on_position_changed(clamped)

    def _move_to_normalized(self, x: float, y: float, *, notify: bool = True) -> bool:
        if not (math.isfinite(x) and math.isfinite(y)):
            return False
        bounded = CustomPosition(
            min(max(x, 0.0), 1.0),
            min(max(y, 0.0), 1.0),
        )
        self._set_position(bounded, notify=notify)
        return True

    def _update_layout(self, width: float, height: float) -> PageLayout | None:
        self._canvas_width = float(width)
        self._canvas_height = float(height)
        self._layout = None
        if not self._has_page():
            return None
        try:
            self._layout = fit_page_in_canvas(
                self._display_width,
                self._display_height,
                self._canvas_width,
                self._canvas_height,
                padding=CANVAS_PADDING,
            )
        except ValueError:
            self._layout = None
        return self._layout

    def _current_layout(self) -> PageLayout | None:
        if not self._has_page():
            return None
        width = self.get_width()
        height = self.get_height()
        if (
            isinstance(width, (int, float))
            and isinstance(height, (int, float))
            and width > 0
            and height > 0
        ):
            if (
                float(width) != self._canvas_width
                or float(height) != self._canvas_height
                or self._layout is None
            ):
                return self._update_layout(float(width), float(height))
        if self._layout is None and self._canvas_width > 0 and self._canvas_height > 0:
            return self._update_layout(self._canvas_width, self._canvas_height)
        return self._layout

    def _stamp_display_rect(self) -> tuple[float, float, float, float] | None:
        if not self._has_page():
            return None
        stamp_width, stamp_height = self._stamp_size_points()
        return resolve_custom_display_rect(
            self._position,
            self._display_width,
            self._display_height,
            stamp_width,
            stamp_height,
        )

    def _stamp_canvas_rect(self, layout: PageLayout) -> tuple[float, float, float, float] | None:
        rect = self._stamp_display_rect()
        if rect is None:
            return None
        return display_to_canvas_rect(layout, rect)

    def _effective_stamp_size(self) -> tuple[float, float]:
        stamp_width, stamp_height = self._stamp_size_points()
        if not self._has_page():
            return stamp_width, stamp_height
        scale = min(
            1.0,
            self._display_width / stamp_width,
            self._display_height / stamp_height,
        )
        return stamp_width * scale, stamp_height * scale

    def _is_point_in_stamp(self, canvas_x: float, canvas_y: float) -> bool:
        layout = self._current_layout()
        if layout is None:
            return False
        rect = self._stamp_canvas_rect(layout)
        if rect is None:
            return False
        x0, y0, x1, y1 = rect
        return x0 <= canvas_x <= x1 and y0 <= canvas_y <= y1

    @staticmethod
    def _canvas_point_to_clamped_display(
        layout: PageLayout, canvas_x: float, canvas_y: float
    ) -> tuple[float, float]:
        displayed_width = layout.page_width * layout.scale
        displayed_height = layout.page_height * layout.scale
        clamped_x = min(max(canvas_x, layout.offset_x), layout.offset_x + displayed_width)
        clamped_y = min(max(canvas_y, layout.offset_y), layout.offset_y + displayed_height)
        return (
            (clamped_x - layout.offset_x) / layout.scale,
            (clamped_y - layout.offset_y) / layout.scale,
        )

    # -- Pointer, drag and keyboard handling -----------------------------

    def _process_click(self, canvas_x: float, canvas_y: float) -> bool:
        layout = self._current_layout()
        if layout is None:
            return False
        display = canvas_to_display_point(layout, canvas_x, canvas_y)
        if display is None:
            return False
        if self._is_point_in_stamp(canvas_x, canvas_y):
            return False
        return self._move_to_normalized(
            display[0] / self._display_width,
            display[1] / self._display_height,
            notify=True,
        )

    def _drag_begin(self, canvas_x: float, canvas_y: float) -> bool:
        layout = self._current_layout()
        if layout is None:
            return False
        display = canvas_to_display_point(layout, canvas_x, canvas_y)
        if display is None:
            return False
        rect = self._stamp_display_rect()
        if rect is None:
            return False

        if not (rect[0] <= display[0] <= rect[2] and rect[1] <= display[1] <= rect[3]):
            self._move_to_normalized(
                display[0] / self._display_width,
                display[1] / self._display_height,
                notify=True,
            )
            rect = self._stamp_display_rect() or rect

        self._drag_start_canvas = (canvas_x, canvas_y)
        self._drag_grab_offset = (display[0] - rect[0], display[1] - rect[1])
        self._dragging = True
        self.set_cursor_from_name("grabbing")
        return True

    def _drag_update(self, offset_x: float, offset_y: float) -> bool:
        if not self._dragging or self._drag_start_canvas is None or self._drag_grab_offset is None:
            return False
        layout = self._current_layout()
        if layout is None:
            return False
        canvas_x = self._drag_start_canvas[0] + offset_x
        canvas_y = self._drag_start_canvas[1] + offset_y
        display_x, display_y = self._canvas_point_to_clamped_display(layout, canvas_x, canvas_y)
        stamp_width, stamp_height = self._effective_stamp_size()
        center_x = display_x - self._drag_grab_offset[0] + stamp_width / 2.0
        center_y = display_y - self._drag_grab_offset[1] + stamp_height / 2.0
        return self._move_to_normalized(
            center_x / self._display_width,
            center_y / self._display_height,
            notify=True,
        )

    def _drag_end(self) -> None:
        self._dragging = False
        self._drag_start_canvas = None
        self._drag_grab_offset = None
        self.set_cursor_from_name("grab" if self._hovering_stamp else None)

    def _handle_key(self, keyval: object, shift: bool = False) -> bool:
        if keyval in (_KEY_PAGE_UP, _KEY_PAGE_DOWN):
            delta = -1 if keyval == _KEY_PAGE_UP else 1
            if self._on_page_requested is not None:
                self._on_page_requested(delta)
            return True

        if not self._has_page():
            return False

        step_mm = NUDGE_LARGE_STEP_MM if shift else NUDGE_STEP_MM
        if keyval == _KEY_LEFT:
            dx_mm, dy_mm = -step_mm, 0.0
        elif keyval == _KEY_RIGHT:
            dx_mm, dy_mm = step_mm, 0.0
        elif keyval == _KEY_UP:
            dx_mm, dy_mm = 0.0, -step_mm
        elif keyval == _KEY_DOWN:
            dx_mm, dy_mm = 0.0, step_mm
        else:
            return False

        dx = dx_mm * MM_TO_PT / self._display_width
        dy = dy_mm * MM_TO_PT / self._display_height
        return self._move_to_normalized(self._position.x + dx, self._position.y + dy)

    @staticmethod
    def _shift_pressed(state: object) -> bool:
        try:
            return bool(int(state) & _SHIFT_MASK)
        except (TypeError, ValueError):
            return False

    # -- GTK signal handlers ---------------------------------------------

    def _on_click_pressed(self, _gesture, _n_press: int, x: float, y: float) -> None:
        self.grab_focus()
        self._process_click(x, y)

    def _on_drag_begin(self, _gesture, start_x: float, start_y: float) -> None:
        self.grab_focus()
        self._drag_begin(start_x, start_y)

    def _on_drag_update(self, _gesture, offset_x: float, offset_y: float) -> None:
        self._drag_update(offset_x, offset_y)

    def _on_drag_end(self, _gesture, offset_x: float, offset_y: float) -> None:
        self._drag_update(offset_x, offset_y)
        self._drag_end()

    def _on_key_pressed(self, _controller, keyval: object, _keycode: int, state: object) -> bool:
        return self._handle_key(keyval, self._shift_pressed(state))

    def _on_focus_enter(self, _controller) -> None:
        self._focused = True
        self.queue_draw()

    def _on_focus_leave(self, _controller) -> None:
        self._focused = False
        self.queue_draw()

    def _on_motion(self, _controller, x: float, y: float) -> None:
        over = self._is_point_in_stamp(x, y)
        if over == self._hovering_stamp:
            return
        self._hovering_stamp = over
        if not self._dragging:
            self.set_cursor_from_name("grab" if over else None)

    def _on_motion_leave(self, _controller) -> None:
        self._hovering_stamp = False
        if not self._dragging:
            self.set_cursor_from_name(None)

    # -- Drawing ----------------------------------------------------------

    def _refresh_drawing(self) -> None:
        self._update_accessible_description()
        self.queue_draw()

    def _accessible_description(self) -> str:
        x_percent = round(self._position.x * 100)
        y_percent = round(self._position.y * 100)
        return _(
            "Signature sample position: {x}% from left, {y}% from top. "
            "Use the arrow keys to move it, hold Shift for larger steps, "
            "and use Page Up or Page Down to change the page."
        ).format(x=x_percent, y=y_percent)

    def _update_accessible_description(self) -> None:
        from pdfsigner.gui.a11y import set_accessible_description

        set_accessible_description(self, self._accessible_description())

    def _on_draw(self, _area, cr, width: int, height: int) -> None:
        layout = self._update_layout(width, height)

        cr.set_source_rgb(0.92, 0.92, 0.92)
        cr.paint()

        if layout is None or self._page_pixbuf is None:
            if self._focused:
                self._draw_focus_ring(cr, width, height)
            return

        page_x = layout.offset_x
        page_y = layout.offset_y
        page_canvas_width = self._display_width * layout.scale
        page_canvas_height = self._display_height * layout.scale

        pix_width = self._page_pixbuf.get_width()
        pix_height = self._page_pixbuf.get_height()
        if pix_width > 0 and pix_height > 0:
            cr.save()
            cr.rectangle(page_x, page_y, page_canvas_width, page_canvas_height)
            cr.clip()
            cr.translate(page_x, page_y)
            cr.scale(page_canvas_width / pix_width, page_canvas_height / pix_height)
            Gdk.cairo_set_source_pixbuf(cr, self._page_pixbuf, 0.0, 0.0)
            cr.paint()
            cr.restore()

        cr.set_source_rgb(0.35, 0.35, 0.35)
        cr.set_line_width(1.0)
        cr.rectangle(page_x, page_y, page_canvas_width, page_canvas_height)
        cr.stroke()

        canvas_rect = self._stamp_canvas_rect(layout)
        if canvas_rect is not None:
            self._draw_stamp(cr, canvas_rect)

        if self._focused:
            self._draw_focus_ring(cr, width, height)

    def _draw_stamp(self, cr, canvas_rect: tuple[float, float, float, float]) -> None:
        x0, y0, x1, y1 = canvas_rect
        box_width = x1 - x0
        box_height = y1 - y0

        cr.save()
        cr.rectangle(x0, y0, box_width, box_height)
        cr.clip()

        drew_template = False
        if self._template_pixbuf is not None:
            image_width = self._template_pixbuf.get_width()
            image_height = self._template_pixbuf.get_height()
            if image_width > 0 and image_height > 0:
                offset_x, offset_y, draw_width, draw_height = fit_stamp_in_box(
                    image_width,
                    image_height,
                    box_width,
                    box_height,
                )
                cr.save()
                cr.translate(x0 + offset_x, y0 + offset_y)
                cr.scale(draw_width / image_width, draw_height / image_height)
                Gdk.cairo_set_source_pixbuf(cr, self._template_pixbuf, 0.0, 0.0)
                cr.paint()
                cr.restore()
                drew_template = True

        if not drew_template:
            cr.set_source_rgba(0.20, 0.45, 0.85, 0.18)
            cr.paint()

        cr.restore()

        # High-contrast double border visible over light and dark pages.
        cr.set_source_rgb(1.0, 1.0, 1.0)
        cr.set_line_width(3.0)
        cr.rectangle(x0, y0, box_width, box_height)
        cr.stroke()

        cr.set_source_rgb(0.05, 0.10, 0.25)
        cr.set_line_width(1.5)
        cr.rectangle(x0, y0, box_width, box_height)
        cr.stroke()

    @staticmethod
    def _draw_focus_ring(cr, width: int, height: int) -> None:
        cr.set_source_rgba(0.20, 0.50, 1.0, 0.90)
        cr.set_line_width(2.0)
        cr.rectangle(1.0, 1.0, max(0.0, width - 2.0), max(0.0, height - 2.0))
        cr.stroke()


def _is_positive_finite(value: float) -> bool:
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return False
    return math.isfinite(numeric) and numeric > 0.0
