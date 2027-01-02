"""Dialog for choosing a custom visible-signature position on a PDF page."""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path

from loguru import logger
from PySide6.QtCore import QObject, QRunnable, Qt, QThreadPool, Signal, Slot
from PySide6.QtGui import QCloseEvent, QImage, QPalette, QShowEvent
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.signature import get_builtin_templates_dir, load_template, render_preview
from pdfsigner.gui import icons
from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.pdf_preview import (
    PdfPreviewError,
    RenderedPage,
    determine_preview_page,
    render_pdf_page,
)
from pdfsigner.gui.widgets.pdf_placement_view import (
    PdfPlacementView,
    image_from_rendered_page,
    qimage_from_pil,
)
from pdfsigner.gui.widgets.ui_kit import DialogHeader, apply_shadow
from pdfsigner.i18n import _


def format_scope_label(file_name: str, file_count: int) -> str:
    """Return the file name and the scope the chosen position applies to."""
    count = max(1, int(file_count))
    if count > 1:
        return _("{} · applies to selected pages in {} files").format(file_name, count)
    return _("{} · applies to selected pages").format(file_name)


def format_position_readout(position: CustomPosition) -> str:
    """Return a human-readable percentage readout for the stamp center."""
    return _("Position: {}% from left, {}% from top").format(
        round(position.x * 100),
        round(position.y * 100),
    )


def multipage_visual_copy_warning(page_spec: str, total_pages: int) -> str | None:
    """Return the visual-copy notice when the selection covers several pages."""
    if total_pages <= 1:
        return None
    try:
        from pdfsigner.core.signer.signature_field import get_pages_to_sign

        pages = get_pages_to_sign(total_pages, page_spec)
    except Exception:
        return None
    if len(pages) <= 1:
        return None
    return _("One digital signature is applied; stamps on other pages are visual-only copies.")


def format_preview_error(error: PdfPreviewError) -> str:
    """Translate a typed preview failure into a localized inline message."""
    kind = getattr(error, "kind", "")
    if kind == "encrypted":
        return _(
            "This PDF is encrypted and requires a password. Choose a named position to continue."
        )
    if kind == "password_incorrect":
        return _("The PDF password is incorrect. Choose a named position to continue.")
    if kind == "corrupt":
        return _(
            "This PDF is invalid or corrupt and cannot be previewed. "
            "Choose a named position to continue."
        )
    if kind == "unreadable":
        return _(
            "This PDF file could not be read for preview. Choose a named position to continue."
        )
    if kind == "out_of_range":
        return _("The selected page is not available in this PDF.")
    return _("The PDF preview could not be generated. Choose a named position to continue.")


def overlay_preview_qr_placeholder(
    image,
    qr_position: str = "left",
):
    """Draw a generic QR placeholder on a template preview lacking a QR layer."""
    from PIL import ImageDraw

    from pdfsigner.gui import theme

    tokens = theme.current_tokens()
    ink = tokens["ink"]
    surface = tokens["surface"]
    base = image.convert("RGB")
    width, height = base.size
    if width <= 0 or height <= 0:
        return base
    padding = max(1, int(min(width, height) * 0.08))
    qr_size = max(1, min(height - 2 * padding, int(width * 0.40)))
    x = width - qr_size - padding if qr_position == "right" else padding
    y = (height - qr_size) // 2
    draw = ImageDraw.Draw(base)
    draw.rectangle((x, y, x + qr_size, y + qr_size), fill=surface, outline=ink)
    inner = max(1, int(qr_size * 0.12))
    for row in range(4):
        for col in range(4):
            if (row + col) % 2 == 0:
                cell = (qr_size - 2 * inner) / 4
                cx = x + inner + col * cell
                cy = y + inner + row * cell
                draw.rectangle(
                    (cx, cy, cx + cell - 1, cy + cell - 1),
                    fill=ink,
                )
    return base


def render_template_qimage(
    template_name: str,
    width_px: int = 240,
    *,
    qr_enabled: bool = False,
    qr_position: str = "left",
) -> QImage | None:
    """Render a template preview as a QImage, or return None on failure."""
    if not template_name:
        return None
    try:
        template = load_template(template_name)
        if template is None:
            return None
        image = render_preview(
            template,
            width_px=width_px,
            templates_dir=get_builtin_templates_dir(),
        )
        has_qr_layer = any(
            getattr(layer, "type", None) == "qr"
            for layer in (getattr(template, "layers", None) or [])
        )
        if qr_enabled and not has_qr_layer:
            image = overlay_preview_qr_placeholder(image, qr_position)
        rgb_image = image.convert("RGB")
        result = qimage_from_pil(rgb_image)
        if result.isNull():
            return None
        return result
    except Exception as exc:
        logger.debug(f"Could not create template preview for '{template_name}': {exc}")
        return None


class _PreviewTaskSignals(QObject):
    """Signals emitted from a worker thread back to the dialog."""

    succeeded = Signal(int, object)
    failed = Signal(int, object)


class _PreviewTask(QRunnable):
    """Run a preview helper off the GUI thread."""

    def __init__(
        self,
        task_id: int,
        function: Callable[[], object],
        signals: _PreviewTaskSignals,
    ) -> None:
        super().__init__()
        self._task_id = task_id
        self._function = function
        self._signals = signals
        self.setAutoDelete(True)

    def run(self) -> None:
        try:
            result = self._function()
        except PdfPreviewError as exc:
            self._signals.failed.emit(self._task_id, exc)
        except Exception as exc:
            logger.debug(f"Preview task failed: {exc}")
            self._signals.failed.emit(self._task_id, PdfPreviewError("unreadable"))
        else:
            self._signals.succeeded.emit(self._task_id, result)


@dataclass
class _TaskRecord:
    kind: str
    page_generation: int
    signals: _PreviewTaskSignals
    task: _PreviewTask


class PositionPreviewDialog(QDialog):
    """Modal dialog with a lazy, asynchronously rendered PDF placement view."""

    MAX_RENDER_WIDTH = 1200
    MAX_RENDER_HEIGHT = 1600
    TEMPLATE_PREVIEW_WIDTH = 240

    def __init__(
        self,
        parent: QWidget | None = None,
        pdf_path: Path = Path(),
        page_spec: str = "last",
        template_name: str = "",
        width_mm: float = 50.0,
        height_mm: float = 20.0,
        initial_position: CustomPosition | None = None,
        on_apply: Callable[[CustomPosition], None] | None = None,
        on_cancel: Callable[[], None] | None = None,
        file_count: int = 1,
        password: str | None = None,
        qr_enabled: bool = False,
        qr_position: str = "left",
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(_("Choose Signature Position"))
        self.setModal(True)
        self.resize(900, 700)

        self._pdf_path = Path(pdf_path)
        self._password = password
        self._page_spec = page_spec.strip() if isinstance(page_spec, str) else "last"
        if not self._page_spec:
            self._page_spec = "last"
        self._template_name = template_name or ""
        self._width_mm = float(width_mm)
        self._height_mm = float(height_mm)
        self._on_apply = on_apply
        self._on_cancel = on_cancel
        self._file_count = max(1, int(file_count))
        self._qr_enabled = bool(qr_enabled)
        self._qr_position = qr_position if qr_position in ("left", "right") else "left"

        self._initial_position = initial_position or CustomPosition(0.5, 0.5)
        self._position = self._initial_position

        self._state = "idle"
        self._error_message: str | None = None
        self._page_index: int | None = None
        self._total_pages = 0
        self._generation = 0
        self._closed = False
        self._apply_notified = False
        self._cancel_notified = False
        self._template_started = False
        self._template_image: QImage | None = None
        self._next_task_id = 0
        self._tasks: dict[int, _TaskRecord] = {}

        self._build_ui()

        self._view.set_stamp_size(self._width_mm, self._height_mm)
        self._view.set_position(self._initial_position)
        self._on_position_changed(self._initial_position)
        self._update_page_label()
        self._update_navigation()
        self.destroyed.connect(self._clear_password)
        state_ref = self.__dict__
        self.destroyed.connect(lambda *_args, state=state_ref: state.__setitem__("_password", None))

    def _clear_password(self, *_args: object) -> None:
        """Forget the in-memory PDF password used for preview rendering."""
        self._password = None

    # -- UI construction -------------------------------------------------

    def _build_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 16)
        layout.setSpacing(12)

        self.header = DialogHeader(
            _("Choose Signature Position"),
            _("Click or drag the stamp on the page"),
            self,
        )
        self.title_label = self.header.title_label
        self.subtitle_label = self.header.subtitle_label
        layout.addWidget(self.header)

        toolbar = QFrame(self)
        toolbar.setObjectName("insetCard")
        toolbar_layout = QHBoxLayout(toolbar)
        toolbar_layout.setContentsMargins(10, 8, 12, 8)
        toolbar_layout.setSpacing(8)

        self.prev_button = QPushButton(_("Previous"), toolbar)
        self.prev_button.setObjectName("ghostButton")
        self.prev_button.setToolTip(_("Previous page"))
        self.prev_button.setAccessibleName(_("Previous page"))
        self.prev_button.clicked.connect(self._on_prev_clicked)
        toolbar_layout.addWidget(self.prev_button)

        self.page_label = QLabel(toolbar)
        self.page_label.setObjectName("infoPill")
        self.page_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.page_label.setAccessibleDescription(_("Current preview page"))
        self.page_label.setMinimumWidth(120)
        toolbar_layout.addWidget(self.page_label)

        self.next_button = QPushButton(_("Next"), toolbar)
        self.next_button.setObjectName("ghostButton")
        self.next_button.setToolTip(_("Next page"))
        self.next_button.setAccessibleName(_("Next page"))
        self.next_button.clicked.connect(self._on_next_clicked)
        toolbar_layout.addWidget(self.next_button)

        toolbar_layout.addSpacing(6)
        self.file_label = QLabel(format_scope_label(self._pdf_path.name, self._file_count), toolbar)
        self.file_label.setObjectName("caption")
        self.file_label.setWordWrap(True)
        self.file_label.setAccessibleDescription(_("File name and scope of the position selection"))
        toolbar_layout.addWidget(self.file_label, 1)
        layout.addWidget(toolbar)

        self.loading_label = QLabel(_("Loading preview..."), self)
        self.loading_label.setObjectName("caption")
        self.loading_label.setAccessibleName(_("Loading preview"))
        self.loading_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.loading_label.setVisible(False)
        layout.addWidget(self.loading_label)

        self.error_banner = QFrame(self)
        self.error_banner.setObjectName("banner")
        self.error_banner.setProperty("status", "error")
        self.error_banner.setVisible(False)
        error_layout = QHBoxLayout(self.error_banner)
        error_layout.setContentsMargins(12, 8, 12, 8)
        error_layout.setSpacing(8)
        self.error_icon = IconLabel(
            "alert-triangle",
            tone="error",
            size=18,
            parent=self.error_banner,
        )
        error_layout.addWidget(self.error_icon, 0, Qt.AlignmentFlag.AlignTop)
        self.error_label = QLabel(self.error_banner)
        self.error_label.setObjectName("errorText")
        self.error_label.setWordWrap(True)
        self.error_label.setAccessibleName(_("Preview error"))
        self.error_label.setAccessibleDescription(_("Preview error details"))
        self.error_label.setVisible(False)
        error_layout.addWidget(self.error_label, 1)
        layout.addWidget(self.error_banner)

        self.canvas_card = QFrame(self)
        self.canvas_card.setObjectName("cardSurface")
        self.canvas_card.setProperty("role", "placementCanvas")
        apply_shadow(self.canvas_card, blur=26, y_offset=5, alpha=24)
        canvas_layout = QVBoxLayout(self.canvas_card)
        canvas_layout.setContentsMargins(8, 8, 8, 8)
        canvas_layout.setSpacing(0)

        self.placement_view = PdfPlacementView(self.canvas_card)
        self.placement_view.setMinimumSize(520, 380)
        view_palette = self.placement_view.palette()
        view_palette.setColor(
            QPalette.ColorRole.Window,
            view_palette.color(QPalette.ColorRole.AlternateBase),
        )
        self.placement_view.setPalette(view_palette)
        self._view = self.placement_view
        self._view.position_changed.connect(self._on_position_changed)
        self._view.page_requested.connect(self._handle_page_requested)
        canvas_layout.addWidget(self._view)
        layout.addWidget(self.canvas_card, 1)

        footer = QFrame(self)
        footer.setObjectName("dialogFooter")
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(0, 12, 0, 0)
        footer_layout.setSpacing(12)

        info_layout = QVBoxLayout()
        info_layout.setContentsMargins(0, 0, 0, 0)
        info_layout.setSpacing(4)

        self.readout_label = QLabel(footer)
        self.readout_label.setObjectName("infoPill")
        self.readout_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        self.readout_label.setAccessibleDescription(
            _("Signature stamp center position on the current page")
        )
        info_layout.addWidget(self.readout_label, 0, Qt.AlignmentFlag.AlignLeft)

        self.visual_copy_warning = QLabel(footer)
        self.visual_copy_warning.setObjectName("caption")
        self.visual_copy_warning.setWordWrap(True)
        self.visual_copy_warning.setVisible(False)
        self.visual_copy_warning.setAccessibleName(_("Multi-page signing notice"))
        self.visual_copy_warning.setAccessibleDescription(
            _("One digital signature is applied; stamps on other pages are visual-only copies.")
        )
        info_layout.addWidget(self.visual_copy_warning)

        self.hint_label = QLabel(
            _("Click or drag the stamp. Arrow keys nudge 1 mm (Shift: 10 mm)."),
            footer,
        )
        self.hint_label.setObjectName("caption")
        self.hint_label.setWordWrap(True)
        info_layout.addWidget(self.hint_label)
        footer_layout.addLayout(info_layout, 1)

        self.cancel_button = QPushButton(_("Cancel"), footer)
        self.cancel_button.setObjectName("ghostButton")
        self.cancel_button.setAccessibleName(_("Cancel"))
        icons.apply_icon(self.cancel_button, "x", tone="muted", size=16)
        self.cancel_button.clicked.connect(self._handle_cancel)
        footer_layout.addWidget(self.cancel_button, 0, Qt.AlignmentFlag.AlignBottom)

        self.apply_button = QPushButton(_("Use This Position"), footer)
        self.apply_button.setObjectName("primaryButton")
        self.apply_button.setAccessibleName(_("Use This Position"))
        icons.apply_icon(self.apply_button, "check", tone="on_accent", size=16)
        self.apply_button.setEnabled(False)
        self.apply_button.clicked.connect(self._handle_apply)
        footer_layout.addWidget(self.apply_button, 0, Qt.AlignmentFlag.AlignBottom)
        layout.addWidget(footer)

    # -- Lazy loading ----------------------------------------------------

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        self._start_initial_load()

    def _start_initial_load(self) -> None:
        if self._closed or self._state != "idle":
            return
        self._state = "loading"
        self._set_loading_ui()
        self._start_template_preview()
        self._generation += 1
        generation = self._generation
        password = self._password
        self._submit_task(
            "determine",
            lambda: determine_preview_page(
                self._pdf_path,
                self._page_spec,
                password=password,
            ),
            generation,
        )

    def _begin_page(self, generation: int, page_index: int, total_pages: int) -> None:
        if self._closed or generation != self._generation:
            return
        self._total_pages = max(0, int(total_pages))
        if self._total_pages > 0:
            clamped_index = max(0, min(int(page_index), self._total_pages - 1))
        else:
            clamped_index = 0
        self._page_index = clamped_index
        warning = multipage_visual_copy_warning(self._page_spec, self._total_pages)
        self.visual_copy_warning.setText(warning or "")
        self.visual_copy_warning.setVisible(bool(warning))
        self._update_page_label()
        self._update_navigation()
        self._load_page(clamped_index)

    def _load_page(self, page_index: int) -> None:
        if self._closed:
            return
        if self._total_pages > 0 and (page_index < 0 or page_index >= self._total_pages):
            return
        self._page_index = int(page_index)
        self._state = "loading"
        self._error_message = None
        self._set_loading_ui()
        self._update_page_label()
        self._update_navigation()
        self._generation += 1
        generation = self._generation
        target = self._page_index
        password = self._password
        self._submit_task(
            "render",
            lambda: render_pdf_page(
                self._pdf_path,
                target,
                max_width_px=self.MAX_RENDER_WIDTH,
                max_height_px=self.MAX_RENDER_HEIGHT,
                password=password,
            ),
            generation,
        )

    def _submit_task(
        self,
        kind: str,
        function: Callable[[], object],
        page_generation: int,
    ) -> int:
        self._next_task_id += 1
        task_id = self._next_task_id
        signals = _PreviewTaskSignals()
        signals.succeeded.connect(self._on_task_succeeded)
        signals.failed.connect(self._on_task_failed)
        task = _PreviewTask(task_id, function, signals)
        self._tasks[task_id] = _TaskRecord(
            kind=kind,
            page_generation=page_generation,
            signals=signals,
            task=task,
        )
        QThreadPool.globalInstance().start(task)
        return task_id

    @Slot(int, object)
    def _on_task_succeeded(self, task_id: int, result: object) -> None:
        record = self._tasks.pop(task_id, None)
        if record is None:
            return
        if record.kind == "template":
            image = result if isinstance(result, QImage) else None
            self._apply_template_image(image)
            return
        if self._closed or record.page_generation != self._generation:
            return
        if record.kind == "determine":
            try:
                if not isinstance(result, tuple) or len(result) != 2:
                    raise TypeError("Expected (page_index, total_pages)")
                page_index, total_pages = result
                self._begin_page(
                    record.page_generation,
                    int(page_index),
                    int(total_pages),
                )
            except (TypeError, ValueError):
                self._handle_error(record.page_generation, PdfPreviewError("unreadable"))
        elif record.kind == "render":
            if isinstance(result, RenderedPage):
                self._apply_rendered_page(record.page_generation, result)
            else:
                self._handle_error(record.page_generation, PdfPreviewError("unreadable"))

    @Slot(int, object)
    def _on_task_failed(self, task_id: int, error: object) -> None:
        record = self._tasks.pop(task_id, None)
        if record is None:
            return
        if record.kind == "template":
            self._apply_template_image(None)
            return
        if self._closed or record.page_generation != self._generation:
            return
        if isinstance(error, PdfPreviewError):
            preview_error = error
        else:
            preview_error = PdfPreviewError("unreadable")
        self._handle_error(record.page_generation, preview_error)

    def _apply_rendered_page(self, generation: int, rendered: RenderedPage) -> bool:
        if self._closed or generation != self._generation:
            return False
        try:
            image = image_from_rendered_page(rendered)
        except Exception as exc:
            logger.debug(f"Could not convert rendered page to image: {exc}")
            return self._handle_error(generation, PdfPreviewError("corrupt"))

        self._state = "ready"
        self._error_message = None
        self._page_index = int(rendered.page_index)
        self._view.set_page(
            image,
            rendered.display_width,
            rendered.display_height,
        )
        self._sync_readout_from_view()
        self.loading_label.setVisible(False)
        self.error_banner.setVisible(False)
        self.error_label.setVisible(False)
        self.apply_button.setEnabled(True)
        self._update_page_label()
        self._update_navigation()
        return True

    def _handle_error(self, generation: int, error: PdfPreviewError) -> bool:
        if self._closed or generation != self._generation:
            return False
        message = format_preview_error(error)
        self._state = "error"
        self._error_message = message
        self.loading_label.setVisible(False)
        self.error_label.setText(message)
        self.error_label.setVisible(True)
        self.error_banner.setVisible(True)
        self.apply_button.setEnabled(False)
        self._view.clear_page()
        self._update_page_label()
        self._update_navigation()
        return True

    # -- Template preview ------------------------------------------------

    def _render_template_preview(self) -> QImage | None:
        if self._qr_enabled or self._qr_position != "left":
            return render_template_qimage(
                self._template_name,
                width_px=self.TEMPLATE_PREVIEW_WIDTH,
                qr_enabled=self._qr_enabled,
                qr_position=self._qr_position,
            )
        return render_template_qimage(
            self._template_name,
            width_px=self.TEMPLATE_PREVIEW_WIDTH,
        )

    def _start_template_preview(self) -> None:
        if self._template_started:
            return
        self._template_started = True
        self._submit_task(
            "template",
            self._render_template_preview,
            0,
        )

    def _apply_template_image(self, image: QImage | None) -> bool:
        if self._closed:
            return False
        self._template_image = image
        self._view.set_template_image(image)
        return True

    def _load_template_preview(self) -> QImage | None:
        image = self._render_template_preview()
        self._apply_template_image(image)
        return image

    # -- Navigation and readout -----------------------------------------

    def _on_prev_clicked(self, _checked: bool = False) -> None:
        self._navigate(-1)

    def _on_next_clicked(self, _checked: bool = False) -> None:
        self._navigate(1)

    def _handle_page_requested(self, delta: int) -> None:
        self._navigate(delta)

    def _navigate(self, delta: int) -> None:
        if self._closed or self._page_index is None or self._total_pages <= 0:
            return
        target = self._page_index + int(delta)
        if target < 0 or target >= self._total_pages:
            return
        self._load_page(target)

    def _on_position_changed(self, position: CustomPosition) -> None:
        if not isinstance(position, CustomPosition):
            return
        self._position = position
        self._update_readout(position)

    def _update_readout(self, position: CustomPosition) -> None:
        self.readout_label.setText(format_position_readout(position))

    def _sync_readout_from_view(self) -> None:
        position = self._view.get_position()
        if isinstance(position, CustomPosition):
            self._on_position_changed(position)

    def get_position(self) -> CustomPosition:
        """Return the currently selected clamp-safe position."""
        position = self._view.get_position()
        if isinstance(position, CustomPosition):
            return position
        return self._position

    @property
    def position(self) -> CustomPosition:
        """Currently selected position."""
        return self.get_position()

    def _update_page_label(self) -> None:
        if self._page_index is None and self._state == "error":
            self.page_label.setText(_("Page unavailable"))
        elif self._page_index is None:
            self.page_label.setText(_("Loading page..."))
        elif self._total_pages > 0:
            self.page_label.setText(
                _("Page {} of {}").format(self._page_index + 1, self._total_pages)
            )
        else:
            self.page_label.setText(_("Page {}").format(self._page_index + 1))

    def _update_navigation(self) -> None:
        if self._page_index is None or self._total_pages <= 1:
            can_previous = False
            can_next = False
        else:
            can_previous = self._page_index > 0
            can_next = self._page_index < self._total_pages - 1
        self.prev_button.setEnabled(can_previous)
        self.next_button.setEnabled(can_next)

    def _set_loading_ui(self) -> None:
        self.error_banner.setVisible(False)
        self.error_label.setVisible(False)
        self.loading_label.setVisible(True)
        self.apply_button.setEnabled(False)

    # -- Actions ---------------------------------------------------------

    def _notify_cancel(self) -> None:
        if self._apply_notified or self._cancel_notified:
            return
        self._cancel_notified = True
        if self._on_cancel is not None:
            self._on_cancel()

    def _handle_cancel(self, _checked: bool = False) -> None:
        if self._closed or self._apply_notified:
            return
        self.reject()

    def reject(self) -> None:
        if self._apply_notified:
            return
        if not self._closed:
            self._closed = True
            self._generation += 1
            try:
                self._notify_cancel()
            finally:
                self._clear_password()
                super().reject()
        else:
            self._clear_password()
            super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt override
        if not self._apply_notified and not self._closed:
            self._closed = True
            self._generation += 1
            self._notify_cancel()
        self._clear_password()
        super().closeEvent(event)

    def _handle_apply(self, _checked: bool = False) -> None:
        if self._apply_notified or self._closed:
            return
        if self._state != "ready" or self._error_message is not None:
            return
        position = self._view.get_position()
        if not isinstance(position, CustomPosition):
            position = self._position
        self._apply_notified = True
        try:
            if self._on_apply is not None:
                self._on_apply(position)
        finally:
            self._closed = True
            self._generation += 1
            self._clear_password()
            self.accept()
