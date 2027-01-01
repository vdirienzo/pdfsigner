"""Live PDF page preview with the signature stamp overlaid.

Keeps the signature options flow self-contained: the panel renders the first
selected page at a bounded size (no network or certificate access) and
overlays either the selected stamp template or a visible stamp outline at the
chosen position. Debounced rendering triggered by option changes runs on a
``QThreadPool`` worker so large PDFs never block the dialog; stale results are
discarded via a generation counter and delivered back to the widget with
queued Qt signals. Tests can call
:meth:`SignaturePreviewPanel.refresh_now` to render synchronously without
waiting for the event loop.
"""

from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from functools import partial
from pathlib import Path
from typing import Any

from loguru import logger
from PySide6.QtCore import (
    QEvent,
    QObject,
    QPointF,
    QRectF,
    QRunnable,
    Qt,
    QThreadPool,
    QTimer,
    Signal,
    Slot,
)
from PySide6.QtGui import (
    QCloseEvent,
    QColor,
    QFont,
    QImage,
    QPainter,
    QPainterPath,
    QPen,
    QPixmap,
)
from PySide6.QtWidgets import QLabel, QSizePolicy, QStackedWidget, QVBoxLayout, QWidget

from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    fit_stamp_in_box,
    resolve_custom_display_rect,
)
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.gui import theme
from pdfsigner.gui.components import repolish
from pdfsigner.gui.dialogs.position_preview_dialog import render_template_qimage
from pdfsigner.gui.models import normalize_pdf_passwords, normalize_pdf_path
from pdfsigner.gui.pdf_preview import (
    PdfPreviewError,
    determine_preview_page,
    render_pdf_page,
)
from pdfsigner.gui.signature_options import resolve_template_dimensions
from pdfsigner.gui.widgets.pdf_placement_view import image_from_rendered_page
from pdfsigner.i18n import _

MM_TO_PT = 72.0 / 25.4
PAGE_MARGIN_PT = 36.0


def format_preview_panel_error(error: PdfPreviewError) -> str:
    """Return a friendly inline message for a typed preview failure."""
    kind = getattr(error, "kind", "")
    if kind == "encrypted":
        return _(
            "This PDF is encrypted and requires a password. Other options can still be changed."
        )
    if kind == "password_incorrect":
        return _("The PDF password is incorrect. Other options can still be changed.")
    if kind == "corrupt":
        return _(
            "This PDF is invalid or corrupt and cannot be previewed. "
            "Other options can still be changed."
        )
    if kind == "unreadable":
        return _("This PDF could not be read for preview. Other options can still be changed.")
    if kind == "out_of_range":
        return _("The selected page is not available in this PDF.")
    return _("The PDF preview could not be generated. Other options can still be changed.")


def compute_stamp_display_rect(
    page_width: float,
    page_height: float,
    stamp_width: float,
    stamp_height: float,
    preference: PositionPreference,
    custom_position: CustomPosition | None = None,
) -> tuple[float, float, float, float]:
    """Return the stamp rectangle in displayed page points (top-left origin)."""
    if page_width <= 0.0 or page_height <= 0.0:
        return (0.0, 0.0, 0.0, 0.0)
    scale = min(1.0, page_width / stamp_width, page_height / stamp_height)
    width = stamp_width * scale
    height = stamp_height * scale

    if preference is PositionPreference.CUSTOM and isinstance(custom_position, CustomPosition):
        return resolve_custom_display_rect(
            custom_position,
            page_width,
            page_height,
            stamp_width,
            stamp_height,
        )

    margin = min(PAGE_MARGIN_PT, page_width * 0.1, page_height * 0.1)
    if preference is PositionPreference.TOP_LEFT:
        x0, y0 = margin, margin
    elif preference is PositionPreference.TOP_RIGHT:
        x0, y0 = page_width - margin - width, margin
    elif preference is PositionPreference.BOTTOM_LEFT:
        x0, y0 = margin, page_height - margin - height
    elif preference is PositionPreference.BOTTOM_CENTER:
        x0, y0 = (page_width - width) / 2.0, page_height - margin - height
    else:
        # BOTTOM_RIGHT and AUTO fall back to the lower-right corner.
        x0, y0 = page_width - margin - width, page_height - margin - height

    x0 = min(max(x0, 0.0), max(0.0, page_width - width))
    y0 = min(max(y0, 0.0), max(0.0, page_height - height))
    return (x0, y0, x0 + width, y0 + height)


def compose_page_preview(
    page_image: QImage,
    page_width: float,
    page_height: float,
    *,
    template: str,
    visible: bool,
    width_mm: float,
    height_mm: float,
    preference: PositionPreference,
    custom_position: CustomPosition | None = None,
) -> QImage:
    """Return a copy of the rendered page with the stamp overlaid."""
    result = page_image.convertToFormat(QImage.Format.Format_ARGB32_Premultiplied)
    if not visible or width_mm <= 0.0 or height_mm <= 0.0:
        return result

    image_width = float(result.width())
    image_height = float(result.height())
    if image_width <= 0.0 or image_height <= 0.0:
        return result

    stamp_rect = compute_stamp_display_rect(
        page_width,
        page_height,
        width_mm * MM_TO_PT,
        height_mm * MM_TO_PT,
        preference,
        custom_position,
    )
    x0, y0, x1, y1 = stamp_rect
    if x1 <= x0 or y1 <= y0:
        return result

    sx = image_width / page_width
    sy = image_height / page_height
    box = QRectF(x0 * sx, y0 * sy, (x1 - x0) * sx, (y1 - y0) * sy)
    if box.width() <= 0.5 or box.height() <= 0.5:
        return result

    tokens = theme.current_tokens()
    accent = QColor(tokens["accent"])
    accent_fill = QColor(accent)
    accent_fill.setAlpha(45)
    border = QPen(accent)
    border.setWidthF(2.0)

    radius = max(2.0, min(8.0, min(box.width(), box.height()) * 0.12))
    clip_path = QPainterPath()
    clip_path.addRoundedRect(box, radius, radius)

    template_image = render_template_qimage(template, width_px=240) if template else None

    painter = QPainter(result)
    try:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
        painter.save()
        painter.setClipPath(clip_path)
        drawn_template = False
        if template_image is not None and not template_image.isNull():
            image_w = float(template_image.width())
            image_h = float(template_image.height())
            if image_w > 0.0 and image_h > 0.0:
                offset_x, offset_y, draw_w, draw_h = fit_stamp_in_box(
                    image_w,
                    image_h,
                    box.width(),
                    box.height(),
                )
                target = QRectF(
                    box.x() + offset_x,
                    box.y() + offset_y,
                    draw_w,
                    draw_h,
                )
                painter.drawImage(target, template_image)
                drawn_template = True
        if not drawn_template:
            painter.fillRect(box, accent_fill)
            hatch = QColor(accent)
            hatch.setAlpha(85)
            hatch_pen = QPen(hatch)
            hatch_pen.setWidthF(1.0)
            painter.setPen(hatch_pen)
            step = max(6.0, min(box.width(), box.height()) / 6.0)
            offset = -box.height()
            while offset < box.width():
                painter.drawLine(
                    QPointF(box.x() + offset, box.bottom()),
                    QPointF(box.x() + offset + box.height(), box.top()),
                )
                offset += step
            if box.width() >= 40.0 and box.height() >= 16.0:
                label_color = QColor(accent)
                label_color.setAlpha(210)
                painter.setPen(QPen(label_color))
                font = QFont(painter.font())
                font.setBold(True)
                font.setPixelSize(max(8, int(min(box.height() * 0.3, 12.0))))
                painter.setFont(font)
                painter.drawText(box, Qt.AlignmentFlag.AlignCenter, _("Signature"))
        painter.restore()
        painter.setPen(border)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawRoundedRect(box, radius, radius)
    finally:
        painter.end()

    return result


@dataclass(frozen=True)
class _PreviewSnapshot:
    """Immutable inputs for one preview render."""

    path: Path
    page_spec: str
    template: str
    visible: bool
    width_mm: float
    height_mm: float
    preference: PositionPreference
    custom_position: CustomPosition | None
    password: str | None = field(default=None, repr=False)


@dataclass(frozen=True)
class _PreviewRenderResult:
    """Composited preview produced by a worker or the synchronous path."""

    page_index: int
    total_pages: int
    image: QImage
    template: str
    visible: bool


def render_preview_snapshot(
    snapshot: _PreviewSnapshot,
    *,
    max_width_px: int = 380,
    max_height_px: int = 520,
) -> _PreviewRenderResult:
    """Render and compose one preview snapshot.

    The PDF helpers only touch ``fitz`` and ``QImage``; this function is safe
    to call from a ``QThreadPool`` worker as well as from the GUI thread.
    """
    page_index, total_pages = determine_preview_page(
        snapshot.path,
        snapshot.page_spec,
        password=snapshot.password,
    )
    rendered = render_pdf_page(
        snapshot.path,
        page_index,
        max_width_px=max_width_px,
        max_height_px=max_height_px,
        password=snapshot.password,
    )
    page_image = image_from_rendered_page(rendered)
    composite = compose_page_preview(
        page_image,
        float(rendered.display_width),
        float(rendered.display_height),
        template=snapshot.template,
        visible=snapshot.visible,
        width_mm=snapshot.width_mm,
        height_mm=snapshot.height_mm,
        preference=snapshot.preference,
        custom_position=snapshot.custom_position,
    )
    if composite.isNull():
        raise ValueError("Rendered preview is empty")
    return _PreviewRenderResult(
        page_index=int(page_index),
        total_pages=int(total_pages),
        image=composite,
        template=snapshot.template,
        visible=snapshot.visible,
    )


class _PreviewTaskSignals(QObject):
    """Signals emitted from a preview worker thread back to the panel."""

    succeeded = Signal(int, int, object)
    failed = Signal(int, int, object)


class _PreviewTask(QRunnable):
    """Run one preview helper off the GUI thread."""

    def __init__(
        self,
        task_id: int,
        generation: int,
        function: Callable[[], object],
        signals: _PreviewTaskSignals,
    ) -> None:
        super().__init__()
        self._task_id = task_id
        self._generation = generation
        self._function = function
        self._signals = signals
        self.setAutoDelete(True)

    def run(self) -> None:
        try:
            try:
                result = self._function()
            except Exception as exc:
                self._signals.failed.emit(self._task_id, self._generation, exc)
            else:
                self._signals.succeeded.emit(self._task_id, self._generation, result)
        finally:
            _ACTIVE_TASKS.discard(self)


_ACTIVE_TASKS: set[_PreviewTask] = set()


@dataclass
class _PreviewTaskRecord:
    generation: int
    path: Path
    signals: _PreviewTaskSignals
    task: _PreviewTask


class SignaturePreviewPanel(QWidget):
    """Widget showing a bounded live preview of the signature on the PDF page."""

    DEBOUNCE_MS = 150
    MAX_RENDER_WIDTH = 380
    MAX_RENDER_HEIGHT = 520
    DISPLAY_MAX_WIDTH = 340
    DISPLAY_MAX_HEIGHT = 420

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        pdf_passwords: Mapping[Path, str] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("signaturePreviewPanel")
        self.setAccessibleName(_("Signature preview"))
        self.setAccessibleDescription(
            _("Live preview of the signature stamp on the selected PDF page.")
        )
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)

        self._files: list[Path] = []
        self._pdf_passwords: dict[Path, str] = normalize_pdf_passwords(pdf_passwords)
        self._template = ""
        self._page_spec = "last"
        self._visible = False
        self._appearance: SignatureAppearance | None = None
        self._custom_position: CustomPosition | None = None
        self._state = "empty"
        self._generation = 0
        self._closed = False
        self._next_task_id = 0
        self._tasks: dict[int, _PreviewTaskRecord] = {}

        self.page_index: int | None = None
        self.total_pages = 0
        self.last_template = ""
        self.last_visible = False
        self.last_image: QImage | None = None
        self._base_pixmap: QPixmap | None = None

        self._refresh_timer = QTimer(self)
        self._refresh_timer.setSingleShot(True)
        self._refresh_timer.setInterval(self.DEBOUNCE_MS)
        self._refresh_timer.timeout.connect(self._start_async_refresh)
        self.destroyed.connect(self._on_destroyed)
        passwords_ref = self._pdf_passwords
        self.destroyed.connect(lambda *_args, p=passwords_ref: p.clear())

        self._build_ui()
        self._set_empty_state()

    # -- UI construction -------------------------------------------------

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        self.preview_stack = QStackedWidget(self)
        self.preview_stack.setMinimumHeight(220)
        self.preview_stack.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.preview_stack.setAccessibleName(_("Signature preview area"))

        self.preview_label = QLabel(self.preview_stack)
        self.preview_label.setObjectName("templatePreviewLabel")
        self.preview_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.preview_label.setWordWrap(True)
        self.preview_label.setMinimumHeight(220)
        self.preview_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.preview_label.setAccessibleName(_("PDF page preview"))

        self.placeholder_label = QLabel(self.preview_stack)
        self.placeholder_label.setObjectName("templatePreviewLabel")
        self.placeholder_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.placeholder_label.setWordWrap(True)
        self.placeholder_label.setMinimumHeight(220)
        self.placeholder_label.setSizePolicy(
            QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding
        )
        self.placeholder_label.setAccessibleName(_("Preview placeholder"))

        self.preview_stack.addWidget(self.preview_label)
        self.preview_stack.addWidget(self.placeholder_label)
        self.preview_label.installEventFilter(self)
        self.preview_stack.installEventFilter(self)
        layout.addWidget(self.preview_stack, 1)

        self.status_label = QLabel(self)
        self.status_label.setObjectName("caption")
        self.status_label.setWordWrap(True)
        self.status_label.setAccessibleName(_("Preview status"))
        layout.addWidget(self.status_label)

    # -- Public interface ------------------------------------------------

    @property
    def files(self) -> list[Path]:
        """Files currently backing the preview, in selection order."""
        return list(self._files)

    @property
    def pdf_passwords(self) -> dict[Path, str]:
        """Copy of the in-memory PDF passwords used for preview rendering."""
        return normalize_pdf_passwords(self._pdf_passwords)

    @property
    def state(self) -> str:
        """Current preview state: ``empty``, ``loading``, ``ready`` or ``error``."""
        return self._state

    def clear_pdf_passwords(self) -> None:
        """Drop in-memory PDF passwords without scheduling a render."""
        self._pdf_passwords.clear()

    def set_pdf_passwords(self, passwords: Mapping[Path, str] | None) -> None:
        """Attach in-memory per-file PDF passwords used for preview rendering."""
        self._pdf_passwords.clear()
        self._pdf_passwords.update(normalize_pdf_passwords(passwords))
        if self._files:
            self._generation += 1
            self._schedule_refresh()

    def set_files(
        self,
        files: list[Path] | None,
        passwords: Mapping[Path, str] | None = None,
        *,
        pdf_passwords: Mapping[Path, str] | None = None,
    ) -> None:
        """Set the selected files; the first valid PDF is previewed."""
        normalized: list[Path] = []
        for item in files or []:
            if item is None:
                continue
            try:
                path = item if isinstance(item, Path) else Path(item)
            except (TypeError, ValueError, OSError):
                continue
            if not str(path).strip() or str(path).strip() == ".":
                continue
            normalized.append(path)
        mapping = pdf_passwords if pdf_passwords is not None else passwords
        self._pdf_passwords.clear()
        self._pdf_passwords.update(normalize_pdf_passwords(mapping))
        self._generation += 1
        self._files = normalized
        self.page_index = None
        self.total_pages = 0
        if not self._files:
            self._refresh_timer.stop()
            self._set_empty_state()
            return
        self._schedule_refresh()

    def set_preview(
        self,
        template: str,
        page_spec: str,
        visible: bool,
        appearance: SignatureAppearance | None = None,
        custom_position: CustomPosition | None = None,
    ) -> None:
        """Update the preview configuration and schedule a debounced render."""
        self._generation += 1
        self._template = template or ""
        spec = page_spec.strip() if isinstance(page_spec, str) else ""
        self._page_spec = spec or "last"
        self._visible = bool(visible)
        self._appearance = appearance
        self._custom_position = (
            custom_position if isinstance(custom_position, CustomPosition) else None
        )
        if not self._files:
            self._set_empty_state()
            return
        self._schedule_refresh()

    def refresh_now(self) -> None:
        """Render the preview synchronously.

        Cancels any pending debounce and invalidates in-flight async renders
        before applying the synchronous result on the calling thread.
        """
        if self._refresh_timer.isActive():
            self._refresh_timer.stop()
        self._generation += 1
        self._render_preview()

    def is_refresh_pending(self) -> bool:
        """Return whether a debounced refresh is still waiting."""
        return self._refresh_timer.isActive()

    # -- Rendering -------------------------------------------------------

    def _on_destroyed(self, *_args: object) -> None:
        self._closed = True
        self._generation += 1
        self._tasks.clear()
        self._pdf_passwords.clear()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt override
        if self._refresh_timer.isActive():
            self._refresh_timer.stop()
        self._generation += 1
        self._pdf_passwords.clear()
        super().closeEvent(event)

    def _schedule_refresh(self) -> None:
        self._refresh_timer.start()

    def _capture_snapshot(self) -> _PreviewSnapshot | None:
        if not self._files:
            return None
        width_mm, height_mm, preference, custom = self._resolve_overlay_options()
        path = self._files[0]
        password = self._pdf_passwords.get(normalize_pdf_path(path))
        return _PreviewSnapshot(
            path=path,
            page_spec=self._page_spec or "last",
            template=self._template,
            visible=self._visible,
            width_mm=width_mm,
            height_mm=height_mm,
            preference=preference,
            custom_position=custom,
            password=password,
        )

    @Slot()
    def _start_async_refresh(self) -> None:
        if self._closed:
            return
        snapshot = self._capture_snapshot()
        if snapshot is None:
            self._set_empty_state()
            return
        self._generation += 1
        generation = self._generation
        self._set_state("loading")
        self._submit_task(snapshot, generation)

    def _submit_task(self, snapshot: _PreviewSnapshot, generation: int) -> None:
        self._next_task_id += 1
        task_id = self._next_task_id
        signals = _PreviewTaskSignals()
        signals.succeeded.connect(self._on_task_succeeded, Qt.ConnectionType.QueuedConnection)
        signals.failed.connect(self._on_task_failed, Qt.ConnectionType.QueuedConnection)
        function = partial(
            render_preview_snapshot,
            snapshot,
            max_width_px=self.MAX_RENDER_WIDTH,
            max_height_px=self.MAX_RENDER_HEIGHT,
        )
        task = _PreviewTask(task_id, generation, function, signals)
        self._tasks[task_id] = _PreviewTaskRecord(
            generation=generation,
            path=snapshot.path,
            signals=signals,
            task=task,
        )
        _ACTIVE_TASKS.add(task)
        QThreadPool.globalInstance().start(task)

    @Slot(int, int, object)
    def _on_task_succeeded(self, task_id: int, generation: int, result: object) -> None:
        record = self._tasks.pop(task_id, None)
        if record is None:
            return
        if self._closed or generation != self._generation or record.generation != generation:
            return
        if not isinstance(result, _PreviewRenderResult):
            self._report_preview_failure(record.path, PdfPreviewError("unreadable"))
            return
        self._apply_render_result(result, record.path)

    @Slot(int, int, object)
    def _on_task_failed(self, task_id: int, generation: int, error: object) -> None:
        record = self._tasks.pop(task_id, None)
        if record is None:
            return
        if self._closed or generation != self._generation or record.generation != generation:
            return
        if isinstance(error, Exception):
            self._report_preview_failure(record.path, error)
        else:
            self._report_preview_failure(record.path, PdfPreviewError("unreadable"))

    def _report_preview_failure(self, path: Path, error: Exception) -> None:
        if isinstance(error, PdfPreviewError):
            logger.debug(f"Signature preview failed for '{path}': {error}")
            message = format_preview_panel_error(error)
        else:
            logger.debug(f"Unexpected signature preview failure for '{path}': {error}")
            message = format_preview_panel_error(PdfPreviewError("unreadable"))
        self._set_error_state(message)

    def _set_state(self, state: str) -> None:
        changed = state != self._state
        self._state = state
        if self.property("state") != state:
            self.setProperty("state", state)
        if changed:
            repolish(self)

    def _set_status(self, text: str, *, error: bool) -> None:
        self.status_label.setText(text)
        object_name = "errorText" if error else "caption"
        if self.status_label.objectName() != object_name:
            self.status_label.setObjectName(object_name)
            repolish(self.status_label)

    def _set_empty_state(self) -> None:
        self.page_index = None
        self.total_pages = 0
        self.last_template = ""
        self.last_visible = False
        self.last_image = None
        self._base_pixmap = None
        self._set_state("empty")
        self.preview_label.clear()
        self.preview_label.setText("")
        self.placeholder_label.clear()
        self.placeholder_label.setText(_("No PDF selected"))
        self.preview_stack.setCurrentWidget(self.placeholder_label)
        self._set_status(
            _("Select a PDF to preview the signature placement."),
            error=False,
        )

    def _set_error_state(self, message: str) -> None:
        self.page_index = None
        self.total_pages = 0
        self.last_template = ""
        self.last_visible = False
        self.last_image = None
        self._base_pixmap = None
        self._set_state("error")
        self.preview_label.clear()
        self.preview_label.setText("")
        self.placeholder_label.clear()
        self.placeholder_label.setText(_("Preview unavailable"))
        self.preview_stack.setCurrentWidget(self.placeholder_label)
        self._set_status(message, error=True)

    def _resolve_overlay_options(
        self,
    ) -> tuple[float, float, PositionPreference, CustomPosition | None]:
        appearance: Any = self._appearance
        custom = self._custom_position
        if custom is None and appearance is not None:
            candidate = getattr(appearance, "custom_position", None)
            if isinstance(candidate, CustomPosition):
                custom = candidate

        if appearance is not None:
            try:
                width_mm = float(getattr(appearance, "width_mm", 50.0) or 50.0)
                height_mm = float(getattr(appearance, "height_mm", 20.0) or 20.0)
            except (TypeError, ValueError):
                width_mm, height_mm = 50.0, 20.0
            preference: Any = getattr(appearance, "position_preference", PositionPreference.AUTO)
            if not isinstance(preference, PositionPreference):
                try:
                    preference = PositionPreference(str(getattr(preference, "value", preference)))
                except ValueError:
                    preference = PositionPreference.AUTO
        else:
            width_mm, height_mm = resolve_template_dimensions(self._template, 50.0, 20.0)
            preference = (
                PositionPreference.CUSTOM
                if isinstance(custom, CustomPosition)
                else PositionPreference.AUTO
            )

        if width_mm <= 0.0:
            width_mm = 50.0
        if height_mm <= 0.0:
            height_mm = 20.0
        if preference is PositionPreference.CUSTOM and custom is None:
            preference = PositionPreference.AUTO
        if preference is not PositionPreference.CUSTOM:
            custom = None
        return width_mm, height_mm, preference, custom

    def _update_display_pixmap(self) -> None:
        pixmap = self._base_pixmap
        if pixmap is None or pixmap.isNull():
            return
        max_width = self.DISPLAY_MAX_WIDTH
        max_height = self.DISPLAY_MAX_HEIGHT
        if self.preview_label.isVisible():
            available_width = self.preview_label.width() - 28
            available_height = self.preview_label.height() - 28
            if available_width > 0 and available_height > 0:
                max_width = min(max_width, available_width)
                max_height = min(max_height, available_height)
        scaled = pixmap.scaled(
            max(1, max_width),
            max(1, max_height),
            Qt.AspectRatioMode.KeepAspectRatio,
            Qt.TransformationMode.SmoothTransformation,
        )
        self.preview_label.setPixmap(scaled)

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:  # noqa: N802 - Qt override
        if (
            watched in (self.preview_label, self.preview_stack)
            and event.type() == QEvent.Type.Resize
        ):
            self._update_display_pixmap()
        return super().eventFilter(watched, event)

    def _render_preview(self) -> None:
        snapshot = self._capture_snapshot()
        if snapshot is None:
            self._set_empty_state()
            return
        try:
            result = render_preview_snapshot(
                snapshot,
                max_width_px=self.MAX_RENDER_WIDTH,
                max_height_px=self.MAX_RENDER_HEIGHT,
            )
        except Exception as exc:
            self._report_preview_failure(snapshot.path, exc)
            return
        self._apply_render_result(result, snapshot.path)

    def _apply_render_result(self, result: _PreviewRenderResult, path: Path) -> None:
        try:
            pixmap = QPixmap.fromImage(result.image)
            if pixmap.isNull():
                raise ValueError("Rendered preview is empty")
        except Exception as exc:
            self._report_preview_failure(path, exc)
            return
        self._base_pixmap = pixmap
        self.last_image = result.image
        self.page_index = result.page_index
        self.total_pages = result.total_pages
        self.last_template = result.template
        self.last_visible = result.visible
        self.preview_label.setText("")
        self.placeholder_label.clear()
        self.preview_stack.setCurrentWidget(self.preview_label)
        self._update_display_pixmap()
        self._set_state("ready")
        if result.visible:
            mode = _("visible stamp")
        else:
            mode = _("metadata only")
        if result.total_pages > 0:
            status = _("Page {page} of {total} · {mode}").format(
                page=result.page_index + 1,
                total=result.total_pages,
                mode=mode,
            )
        else:
            status = _("Page {page} · {mode}").format(
                page=result.page_index + 1,
                mode=mode,
            )
        self._set_status(status, error=False)
