"""Interactive PDF page preview for choosing a custom signature position."""

from __future__ import annotations

import io
import math
from collections.abc import Callable

from PIL import Image
from PySide6.QtCore import QEvent, QPointF, QRectF, QSize, Qt, Signal
from PySide6.QtGui import (
    QColor,
    QFocusEvent,
    QImage,
    QKeyEvent,
    QMouseEvent,
    QPainter,
    QPainterPath,
    QPaintEvent,
    QPalette,
    QPen,
    QResizeEvent,
)
from PySide6.QtWidgets import QSizePolicy, QWidget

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
from pdfsigner.gui.pdf_preview import RenderedPage
from pdfsigner.i18n import _

MM_TO_PT = 72.0 / 25.4
NUDGE_STEP_MM = 1.0
NUDGE_LARGE_STEP_MM = 10.0
CANVAS_PADDING = 20.0

_KEY_LEFT = int(Qt.Key.Key_Left)
_KEY_RIGHT = int(Qt.Key.Key_Right)
_KEY_UP = int(Qt.Key.Key_Up)
_KEY_DOWN = int(Qt.Key.Key_Down)
_KEY_PAGE_UP = int(Qt.Key.Key_PageUp)
_KEY_PAGE_DOWN = int(Qt.Key.Key_PageDown)


def image_from_rendered_page(rendered: RenderedPage) -> QImage:
    """Convert rendered page RGB bytes into a detached QImage."""
    buffer = bytes(rendered.samples)
    image = QImage(
        buffer,
        int(rendered.width_px),
        int(rendered.height_px),
        int(rendered.stride),
        QImage.Format.Format_RGB888,
    )
    if image.isNull():
        raise ValueError("rendered page does not describe a valid image")
    return image.copy()


def qimage_from_pil(image: Image.Image) -> QImage:
    """Convert a PIL image into a QImage via PNG bytes."""
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    result = QImage()
    result.loadFromData(buffer.getvalue(), "PNG")
    return result


class PdfPlacementView(QWidget):
    """Focusable page preview where the stamp can be clicked, dragged or nudged."""

    position_changed = Signal(object)
    page_requested = Signal(int)

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        on_position_changed: Callable[[CustomPosition], None] | None = None,
        on_page_requested: Callable[[int], None] | None = None,
    ) -> None:
        super().__init__(parent)

        self._on_position_changed = on_position_changed
        self._on_page_requested = on_page_requested

        self._page_image: QImage | None = None
        self._template_image: QImage | None = None
        self._display_width = 0.0
        self._display_height = 0.0
        self._stamp_width_mm = 50.0
        self._stamp_height_mm = 20.0
        self._position = CustomPosition(0.5, 0.5)
        self._field_rect: tuple[float, float, float, float] | None = None
        self._field_label = ""

        self._canvas_width = 0.0
        self._canvas_height = 0.0
        self._layout: PageLayout | None = None
        self._focused = False
        self._hovering_stamp = False
        self._dragging = False
        self._drag_start_canvas: tuple[float, float] | None = None
        self._drag_grab_offset: tuple[float, float] | None = None

        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setMouseTracking(True)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setMinimumSize(480, 360)
        self.setAccessibleName(_("Signature placement preview"))
        self.setAccessibleDescription(self._accessible_description())

    # -- Public interface -------------------------------------------------

    def sizeHint(self) -> QSize:  # noqa: N802 - Qt override
        """Preferred canvas size."""
        return QSize(640, 480)

    def set_page(
        self,
        image: QImage,
        display_width: float,
        display_height: float,
    ) -> None:
        """Set the rendered page image and its displayed size in PDF points."""
        if not isinstance(image, QImage):
            raise TypeError("image must be a QImage")
        if not _is_positive_finite(display_width) or not _is_positive_finite(display_height):
            raise ValueError("page display dimensions must be positive and finite")
        self._page_image = image
        self._display_width = float(display_width)
        self._display_height = float(display_height)
        self._layout = None
        self._set_position(self._position, notify=False)
        self._refresh_drawing()

    def clear_page(self) -> None:
        """Clear the rendered page image while keeping the stamp position."""
        self._page_image = None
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

    def set_template_image(self, image: QImage | None) -> None:
        """Set the optional stamp template preview image."""
        if image is not None and not isinstance(image, QImage):
            raise TypeError("image must be a QImage or None")
        self._template_image = image
        self.update()

    def set_field_overlay(
        self,
        field_rect: tuple[float, float, float, float] | None,
        label: str = "",
    ) -> None:
        """Highlight an existing signature field rectangle in PDF points."""
        if field_rect is None:
            self.clear_field_overlay()
            return
        try:
            x0, y0, x1, y1 = (float(value) for value in field_rect)
        except (TypeError, ValueError) as exc:
            raise ValueError("field_rect must contain four finite numbers") from exc
        if not all(math.isfinite(value) for value in (x0, y0, x1, y1)):
            raise ValueError("field_rect must contain four finite numbers")
        self._field_rect = (x0, y0, x1, y1)
        self._field_label = str(label or "")
        self.update()

    def clear_field_overlay(self) -> None:
        """Remove the existing signature field highlight."""
        if self._field_rect is None and not self._field_label:
            return
        self._field_rect = None
        self._field_label = ""
        self.update()

    @property
    def field_rect(self) -> tuple[float, float, float, float] | None:
        """Existing field rectangle in PDF points, if overlaid."""
        return self._field_rect

    def set_position(self, position: CustomPosition) -> None:
        """Set the normalized stamp center without emitting a change signal."""
        if not isinstance(position, CustomPosition):
            raise TypeError("position must be a CustomPosition")
        self._set_position(position, notify=False)

    def get_position(self) -> CustomPosition:
        """Return the current clamped normalized stamp center."""
        return self._position

    @property
    def position(self) -> CustomPosition:
        """Current clamped normalized stamp center."""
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
            self.setAccessibleDescription(self._accessible_description())
            self.update()
            if notify:
                self.position_changed.emit(clamped)
                if self._on_position_changed is not None:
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
        width = float(self.width())
        height = float(self.height())
        if width > 0.0 and height > 0.0:
            if width != self._canvas_width or height != self._canvas_height or self._layout is None:
                return self._update_layout(width, height)
        if self._layout is None and self._canvas_width > 0.0 and self._canvas_height > 0.0:
            return self._update_layout(self._canvas_width, self._canvas_height)
        return self._layout

    def _field_display_rect(self) -> tuple[float, float, float, float] | None:
        rect = self._field_rect
        if rect is None or not self._has_page():
            return None
        x0, y0, x1, y1 = rect
        left, right = sorted((x0, x1))
        bottom, top = sorted((y0, y1))
        display_x0 = min(max(left, 0.0), self._display_width)
        display_x1 = min(max(right, 0.0), self._display_width)
        display_y0 = min(max(self._display_height - top, 0.0), self._display_height)
        display_y1 = min(max(self._display_height - bottom, 0.0), self._display_height)
        if display_x1 - display_x0 <= 0.5 or display_y1 - display_y0 <= 0.5:
            return None
        return (display_x0, display_y0, display_x1, display_y1)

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
        self._apply_cursor()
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
        self._apply_cursor()

    def _handle_key(self, key: int, shift: bool = False) -> bool:
        try:
            key_value = int(key)
        except (TypeError, ValueError):
            return False

        if key_value in (_KEY_PAGE_UP, _KEY_PAGE_DOWN):
            delta = -1 if key_value == _KEY_PAGE_UP else 1
            self.page_requested.emit(delta)
            if self._on_page_requested is not None:
                self._on_page_requested(delta)
            return True

        if not self._has_page():
            return False

        step_mm = NUDGE_LARGE_STEP_MM if shift else NUDGE_STEP_MM
        if key_value == _KEY_LEFT:
            dx_mm, dy_mm = -step_mm, 0.0
        elif key_value == _KEY_RIGHT:
            dx_mm, dy_mm = step_mm, 0.0
        elif key_value == _KEY_UP:
            dx_mm, dy_mm = 0.0, -step_mm
        elif key_value == _KEY_DOWN:
            dx_mm, dy_mm = 0.0, step_mm
        else:
            return False

        dx = dx_mm * MM_TO_PT / self._display_width
        dy = dy_mm * MM_TO_PT / self._display_height
        return self._move_to_normalized(self._position.x + dx, self._position.y + dy)

    # -- Qt event handlers -----------------------------------------------

    def mousePressEvent(self, event: QMouseEvent) -> None:  # noqa: N802 - Qt override
        if event.button() == Qt.MouseButton.LeftButton:
            self.setFocus(Qt.FocusReason.MouseFocusReason)
            point = event.position()
            canvas_x = float(point.x())
            canvas_y = float(point.y())
            self._process_click(canvas_x, canvas_y)
            self._drag_begin(canvas_x, canvas_y)
            event.accept()
            return
        super().mousePressEvent(event)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:  # noqa: N802 - Qt override
        point = event.position()
        canvas_x = float(point.x())
        canvas_y = float(point.y())
        if self._dragging and self._drag_start_canvas is not None:
            offset_x = canvas_x - self._drag_start_canvas[0]
            offset_y = canvas_y - self._drag_start_canvas[1]
            self._drag_update(offset_x, offset_y)
            event.accept()
            return
        self._update_hover(canvas_x, canvas_y)
        super().mouseMoveEvent(event)

    def mouseReleaseEvent(self, event: QMouseEvent) -> None:  # noqa: N802 - Qt override
        if event.button() == Qt.MouseButton.LeftButton and self._dragging:
            point = event.position()
            canvas_x = float(point.x())
            canvas_y = float(point.y())
            if self._drag_start_canvas is not None:
                offset_x = canvas_x - self._drag_start_canvas[0]
                offset_y = canvas_y - self._drag_start_canvas[1]
                self._drag_update(offset_x, offset_y)
            self._drag_end()
            self._hovering_stamp = self._is_point_in_stamp(canvas_x, canvas_y)
            self._apply_cursor()
            event.accept()
            return
        super().mouseReleaseEvent(event)

    def leaveEvent(self, event: QEvent) -> None:  # noqa: N802 - Qt override
        self._hovering_stamp = False
        if not self._dragging:
            self._apply_cursor()
        super().leaveEvent(event)

    def _update_hover(self, canvas_x: float, canvas_y: float) -> None:
        over = self._is_point_in_stamp(canvas_x, canvas_y)
        if over == self._hovering_stamp:
            return
        self._hovering_stamp = over
        if not self._dragging:
            self._apply_cursor()

    def _apply_cursor(self) -> None:
        if self._dragging:
            self.setCursor(Qt.CursorShape.ClosedHandCursor)
        elif self._hovering_stamp:
            self.setCursor(Qt.CursorShape.OpenHandCursor)
        else:
            self.unsetCursor()

    def keyPressEvent(self, event: QKeyEvent) -> None:  # noqa: N802 - Qt override
        shift = bool(event.modifiers() & Qt.KeyboardModifier.ShiftModifier)
        if self._handle_key(event.key(), shift):
            event.accept()
            return
        super().keyPressEvent(event)

    def focusInEvent(self, event: QFocusEvent) -> None:  # noqa: N802 - Qt override
        self._focused = True
        self.update()
        super().focusInEvent(event)

    def focusOutEvent(self, event: QFocusEvent) -> None:  # noqa: N802 - Qt override
        self._focused = False
        self.update()
        super().focusOutEvent(event)

    def resizeEvent(self, event: QResizeEvent) -> None:  # noqa: N802 - Qt override
        self._layout = None
        super().resizeEvent(event)

    # -- Drawing ----------------------------------------------------------

    def _refresh_drawing(self) -> None:
        self.setAccessibleDescription(self._accessible_description())
        self.update()

    def _accessible_description(self) -> str:
        x_percent = round(self._position.x * 100)
        y_percent = round(self._position.y * 100)
        return _("Position: {x}% from left, {y}% from top").format(x=x_percent, y=y_percent)

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802 - Qt override
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
        width = float(self.width())
        height = float(self.height())
        background = QColor(self.palette().color(QPalette.ColorRole.Window))
        painter.fillRect(QRectF(0.0, 0.0, width, height), background)

        layout = self._update_layout(width, height)
        page_image = self._page_image
        if layout is None or page_image is None or page_image.isNull():
            if self._focused:
                self._draw_focus_ring(painter, width, height)
            painter.end()
            return

        page_x = layout.offset_x
        page_y = layout.offset_y
        page_canvas_width = self._display_width * layout.scale
        page_canvas_height = self._display_height * layout.scale
        page_rect = QRectF(page_x, page_y, page_canvas_width, page_canvas_height)
        page_radius = 5.0

        # Soft two-step elevation instead of a single hard offset rectangle.
        shadow_far = QColor(8, 20, 28, 18)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(shadow_far)
        painter.drawRoundedRect(page_rect.translated(0.0, 7.0), 8.0, 8.0)
        shadow_near = QColor(8, 20, 28, 34)
        painter.setBrush(shadow_near)
        painter.drawRoundedRect(
            page_rect.translated(0.0, 3.0), page_radius + 1.0, page_radius + 1.0
        )

        page_path = QPainterPath()
        page_path.addRoundedRect(page_rect, page_radius, page_radius)
        painter.save()
        painter.setClipPath(page_path)
        painter.drawImage(page_rect, page_image)
        painter.restore()

        border_color = QColor(self.palette().color(QPalette.ColorRole.Mid))
        border_pen = QPen(border_color)
        border_pen.setWidthF(1.0)
        painter.setPen(border_pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(page_rect, page_radius, page_radius)

        field_display = self._field_display_rect()
        if field_display is not None:
            field_canvas = display_to_canvas_rect(layout, field_display)
            self._draw_field_overlay(painter, field_canvas)

        canvas_rect = self._stamp_canvas_rect(layout)
        if canvas_rect is not None:
            self._draw_stamp(painter, canvas_rect)

        if self._focused:
            self._draw_focus_ring(painter, width, height)
        painter.end()

    def _draw_field_overlay(
        self, painter: QPainter, canvas_rect: tuple[float, float, float, float]
    ) -> None:
        x0, y0, x1, y1 = canvas_rect
        box_width = x1 - x0
        box_height = y1 - y0
        if box_width <= 0.0 or box_height <= 0.0:
            return
        highlight = QColor(self.palette().color(QPalette.ColorRole.Highlight))
        if not highlight.isValid():
            highlight = QColor(14, 107, 99)
        box_rect = QRectF(x0, y0, box_width, box_height)
        fill = QColor(highlight)
        fill.setAlpha(32)
        painter.fillRect(box_rect, fill)
        border = QPen(highlight)
        border.setWidthF(2.0)
        border.setStyle(Qt.PenStyle.DashLine)
        painter.setPen(border)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(box_rect, 4.0, 4.0)
        label = self._field_label
        if label and box_width >= 44.0 and box_height >= 18.0:
            label_color = QColor(highlight)
            label_color.setAlpha(220)
            painter.setPen(QPen(label_color))
            font = painter.font()
            font.setBold(True)
            font.setPointSizeF(8.5)
            painter.setFont(font)
            painter.drawText(
                box_rect,
                Qt.AlignmentFlag.AlignCenter.value,
                label,
            )

    def _draw_stamp(
        self, painter: QPainter, canvas_rect: tuple[float, float, float, float]
    ) -> None:
        x0, y0, x1, y1 = canvas_rect
        box_width = x1 - x0
        box_height = y1 - y0
        if box_width <= 0.0 or box_height <= 0.0:
            return

        highlight = QColor(self.palette().color(QPalette.ColorRole.Highlight))
        if not highlight.isValid():
            highlight = QColor(14, 107, 99)

        box_rect = QRectF(x0, y0, box_width, box_height)
        box_radius = 7.0
        box_path = QPainterPath()
        box_path.addRoundedRect(box_rect, box_radius, box_radius)
        painter.save()
        painter.setClipPath(box_path)

        drew_template = False
        template_image = self._template_image
        if template_image is not None and not template_image.isNull():
            image_width = float(template_image.width())
            image_height = float(template_image.height())
            if image_width > 0.0 and image_height > 0.0:
                offset_x, offset_y, draw_width, draw_height = fit_stamp_in_box(
                    image_width,
                    image_height,
                    box_width,
                    box_height,
                )
                target = QRectF(
                    x0 + offset_x,
                    y0 + offset_y,
                    draw_width,
                    draw_height,
                )
                painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
                painter.drawImage(target, template_image)
                drew_template = True

        if not drew_template:
            fill = QColor(highlight)
            fill.setAlpha(38)
            painter.fillRect(box_rect, fill)

            hatch = QColor(highlight)
            hatch.setAlpha(80)
            hatch_pen = QPen(hatch)
            hatch_pen.setWidthF(1.0)
            painter.setPen(hatch_pen)
            step = 10.0
            offset = -box_height
            while offset < box_width:
                painter.drawLine(
                    QPointF(x0 + offset, y1),
                    QPointF(x0 + offset + box_height, y0),
                )
                offset += step

            if box_width >= 44.0 and box_height >= 18.0:
                label_color = QColor(highlight)
                label_color.setAlpha(200)
                painter.setPen(QPen(label_color))
                font = painter.font()
                font.setPointSizeF(9.0)
                font.setBold(True)
                painter.setFont(font)
                painter.drawText(
                    box_rect,
                    Qt.AlignmentFlag.AlignCenter.value,
                    _("Signature"),
                )
        painter.restore()

        # High-contrast double border for light and dark pages.
        base_color = QColor(self.palette().color(QPalette.ColorRole.Base))
        if not base_color.isValid():
            base_color = QColor(255, 255, 255)
        outer_pen = QPen(base_color)
        outer_pen.setWidthF(2.5)
        painter.setPen(outer_pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(box_rect, box_radius, box_radius)

        inner_pen = QPen(highlight)
        inner_pen.setWidthF(1.5)
        painter.setPen(inner_pen)
        painter.drawRoundedRect(box_rect, box_radius, box_radius)

    def _draw_focus_ring(self, painter: QPainter, width: float, height: float) -> None:
        highlight = QColor(self.palette().color(QPalette.ColorRole.Highlight))
        if not highlight.isValid():
            highlight = QColor(30, 120, 255)
        ring = QColor(highlight)
        ring.setAlpha(210)
        pen = QPen(ring)
        pen.setWidthF(2.0)
        painter.setPen(pen)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(
            QRectF(2.0, 2.0, max(0.0, width - 4.0), max(0.0, height - 4.0)),
            10.0,
            10.0,
        )


def _is_positive_finite(value: float) -> bool:
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return False
    return math.isfinite(numeric) and numeric > 0.0
