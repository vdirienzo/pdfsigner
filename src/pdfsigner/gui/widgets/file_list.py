"""File list widget for pending, processing and signed PDF documents.

The widget is intentionally free of PDF validation and filesystem I/O: it
only tracks paths and their presentation state. Dropped files are forwarded
through ``files_dropped`` so the main window can route them through the same
``add_file`` filtering used by the Open dialog.
"""

from __future__ import annotations

from pathlib import Path

from loguru import logger
from PySide6.QtCore import QMimeData, QPointF, Qt, Signal, Slot
from PySide6.QtGui import (
    QColor,
    QDragEnterEvent,
    QDragLeaveEvent,
    QDragMoveEvent,
    QDropEvent,
    QPainter,
    QPainterPath,
    QPaintEvent,
    QPalette,
    QPen,
)
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QScrollArea,
    QSizePolicy,
    QStackedWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.gui import icons
from pdfsigner.i18n import _

_STATUS_SOURCE_LABELS: dict[str, str] = {
    "pending": "Ready",
    "processing": "Signing…",
    "signed": "Signed",
    "error": "Error",
    "warning": "Review",
    "cancelled": "Cancelled",
}

def status_label(status: str) -> str:
    """Return the user-facing badge text for a status key."""
    source = _STATUS_SOURCE_LABELS.get(status)
    return _(source) if source is not None else status


def _repolish(widget: QWidget) -> None:
    """Re-evaluate style-sheet selectors after dynamic property changes."""
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()


def extract_local_paths(mime_data: QMimeData | None) -> list[Path]:
    """Extract local file paths from drag-and-drop MIME data."""
    if mime_data is None or not mime_data.hasUrls():
        return []
    paths: list[Path] = []
    for url in mime_data.urls():
        if not url.isLocalFile():
            continue
        local = url.toLocalFile()
        if local:
            paths.append(Path(local))
    return paths


class _DocumentSignatureMotif(QWidget):
    """Restrained document-with-signature illustration drawn with QPainter."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setFixedSize(104, 118)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setAccessibleName(_("Document with signature"))

    def paintEvent(self, event: QPaintEvent) -> None:  # noqa: N802 - Qt override
        del event
        painter = QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.scale(self.width() / 88.0, self.height() / 100.0)
        palette = self.palette()
        surface = palette.color(QPalette.ColorRole.Base)
        border = palette.color(QPalette.ColorRole.Mid)
        accent = palette.color(QPalette.ColorRole.Link)

        left = 19.0
        top = 6.0
        width = 50.0
        height = 68.0
        fold = 12.0

        page = QPainterPath()
        page.moveTo(left, top)
        page.lineTo(left + width - fold, top)
        page.lineTo(left + width, top + fold)
        page.lineTo(left + width, top + height)
        page.lineTo(left, top + height)
        page.closeSubpath()

        painter.setPen(QPen(border, 1.6))
        painter.setBrush(surface)
        painter.drawPath(page)

        fold_path = QPainterPath()
        fold_path.moveTo(left + width - fold, top)
        fold_path.lineTo(left + width - fold, top + fold)
        fold_path.lineTo(left + width, top + fold)
        painter.setPen(QPen(border, 1.4))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(fold_path)

        line_color = QColor(border)
        line_color.setAlpha(180)
        painter.setPen(QPen(line_color, 2.0, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap))
        for offset, line_width in ((17.0, 30.0), (24.0, 34.0), (31.0, 22.0)):
            painter.drawLine(
                QPointF(left + 9.0, top + offset),
                QPointF(left + 9.0 + line_width, top + offset),
            )

        baseline_y = top + height - 13.0
        faint_line = QColor(border)
        faint_line.setAlpha(150)
        painter.setPen(QPen(faint_line, 1.4))
        painter.drawLine(
            QPointF(left + 8.0, baseline_y),
            QPointF(left + width - 8.0, baseline_y),
        )

        signature = QPainterPath()
        signature.moveTo(left + 10.0, baseline_y - 6.0)
        signature.cubicTo(
            left + 17.0,
            baseline_y - 19.0,
            left + 22.0,
            baseline_y + 1.0,
            left + 29.0,
            baseline_y - 8.0,
        )
        signature.cubicTo(
            left + 35.0,
            baseline_y - 15.0,
            left + 38.0,
            baseline_y - 1.0,
            left + 43.0,
            baseline_y - 7.0,
        )
        signature.lineTo(left + width - 9.0, baseline_y - 4.0)
        painter.setPen(
            QPen(
                accent,
                1.8,
                Qt.PenStyle.SolidLine,
                Qt.PenCapStyle.RoundCap,
                Qt.PenJoinStyle.RoundJoin,
            )
        )
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawPath(signature)
        painter.end()


class EmptyStateWidget(QWidget):
    """Empty drop area shown while the file list has no documents."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("emptyState")
        self.setAttribute(Qt.WidgetAttribute.WA_StyledBackground, True)
        self.setMinimumHeight(180)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setAccessibleName(_("No PDF files"))
        self.setAccessibleDescription(
            _("Drop PDF files here or add files to include them in the signing list.")
        )
        self.setProperty("dragActive", False)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 16, 24, 16)
        layout.setSpacing(8)
        layout.addStretch(1)

        self.motif = _DocumentSignatureMotif(self)
        layout.addWidget(self.motif, 0, Qt.AlignmentFlag.AlignHCenter)

        self.title_label = QLabel(_("Drop PDF files here"), self)
        self.title_label.setObjectName("sectionTitle")
        self.title_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.title_label)

        self.caption_label = QLabel(
            _("or use Open PDFs (Ctrl+O) to add documents"),
            self,
        )
        self.caption_label.setObjectName("caption")
        self.caption_label.setWordWrap(False)
        self.caption_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.caption_label.setMinimumHeight(18)
        layout.addWidget(
            self.caption_label,
            0,
            Qt.AlignmentFlag.AlignHCenter,
        )

        self.hint_label = QLabel(_("PDF · processed locally"), self)
        self.hint_label.setObjectName("trustNote")
        self.hint_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        layout.addWidget(self.hint_label, 0, Qt.AlignmentFlag.AlignHCenter)
        layout.addStretch(1)


class FileRowWidget(QFrame):
    """One PDF row with status badge, metadata and row actions."""

    info_requested = Signal(object)
    remove_requested = Signal(object)

    def __init__(self, path: Path, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.path = Path(path)
        self.setObjectName("fileRow")
        self.setToolTip(str(self.path))

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 11, 10, 11)
        layout.setSpacing(12)

        self.status_badge = QLabel(self)
        self.status_badge.setObjectName("statusBadge")
        self.status_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.status_badge.setMinimumWidth(62)
        self.status_badge.setSizePolicy(
            QSizePolicy.Policy.Fixed,
            QSizePolicy.Policy.Fixed,
        )
        layout.addWidget(self.status_badge, 0, Qt.AlignmentFlag.AlignVCenter)

        text_layout = QVBoxLayout()
        text_layout.setContentsMargins(0, 0, 0, 0)
        text_layout.setSpacing(3)

        self.name_label = QLabel(self.path.name, self)
        self.name_label.setObjectName("fileName")
        self.name_label.setTextFormat(Qt.TextFormat.PlainText)
        self.name_label.setToolTip(str(self.path))
        self.name_label.setMinimumWidth(0)
        self.name_label.setSizePolicy(
            QSizePolicy.Policy.Ignored,
            QSizePolicy.Policy.Preferred,
        )
        text_layout.addWidget(self.name_label)

        self.directory_label = QLabel(str(self.path.parent), self)
        self.directory_label.setObjectName("fileMeta")
        self.directory_label.setTextFormat(Qt.TextFormat.PlainText)
        self.directory_label.setToolTip(str(self.path.parent))
        self.directory_label.setMinimumWidth(0)
        self.directory_label.setSizePolicy(
            QSizePolicy.Policy.Ignored,
            QSizePolicy.Policy.Preferred,
        )
        text_layout.addWidget(self.directory_label)

        self.message_label = QLabel("", self)
        self.message_label.setObjectName("fileMeta")
        self.message_label.setTextFormat(Qt.TextFormat.PlainText)
        self.message_label.setMinimumWidth(0)
        self.message_label.setSizePolicy(
            QSizePolicy.Policy.Ignored,
            QSizePolicy.Policy.Preferred,
        )
        text_layout.addWidget(self.message_label)

        layout.addLayout(text_layout, 1)

        self.info_button = QToolButton(self)
        self.info_button.setObjectName("infoButton")
        icons.apply_icon(self.info_button, "info", tone="muted", size=17)
        self.info_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        self.info_button.setAccessibleName(_("View signature details"))
        self.info_button.setAccessibleDescription(
            _("Validate and show the signature details for {}").format(self.path.name)
        )
        self.info_button.setToolTip(_("View signature details"))
        self.info_button.clicked.connect(self._on_info_clicked)
        layout.addWidget(self.info_button, 0, Qt.AlignmentFlag.AlignVCenter)

        self.remove_button = QToolButton(self)
        self.remove_button.setObjectName("removeButton")
        icons.apply_icon(self.remove_button, "trash", tone="muted", size=16)
        self.remove_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        self.remove_button.setAccessibleName(_("Remove file"))
        self.remove_button.setAccessibleDescription(
            _("Remove {} from the list").format(self.path.name)
        )
        self.remove_button.setToolTip(_("Remove file"))
        self.remove_button.clicked.connect(self._on_remove_clicked)
        layout.addWidget(self.remove_button, 0, Qt.AlignmentFlag.AlignVCenter)

        self.set_status("pending", "")

    def set_status(self, status: str, message: str = "") -> None:
        """Update the status badge and secondary message for this row."""
        label = status_label(status)
        self.status_badge.setText(label)
        self.status_badge.setProperty("status", status)
        self.status_badge.setAccessibleName(_("Status: {}").format(label))
        _repolish(self.status_badge)
        self.message_label.setText(message)
        self.message_label.setToolTip(message)
        self.message_label.setVisible(bool(message))

    @Slot()
    def _on_info_clicked(self, _checked: bool = False) -> None:
        self.info_requested.emit(self.path)

    @Slot()
    def _on_remove_clicked(self, _checked: bool = False) -> None:
        self.remove_requested.emit(self.path)


class FileListWidget(QWidget):
    """List of PDF files with per-file status, drag-and-drop and actions.

    Signals:
        files_changed: emitted after a file is added, removed or cleared.
        info_requested: emitted with a :class:`~pathlib.Path` when the row's
            info button is pressed.
        files_dropped: emitted with a ``list[Path]`` of dropped local files.
            The widget does not add them itself; MainWindow routes them to
            its ``add_files`` handler.
    """

    files_changed = Signal()
    info_requested = Signal(object)
    files_dropped = Signal(list)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAcceptDrops(True)
        self.setAccessibleName(_("PDF files list"))
        self.setAccessibleDescription(
            _("List of PDF files to sign or validate. Drag and drop PDF files here.")
        )

        self._rows: dict[Path, FileRowWidget] = {}
        self._statuses: dict[Path, str] = {}
        self._messages: dict[Path, str] = {}

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(0)

        self.panel = QFrame(self)
        self.panel.setObjectName("fileListSurface")
        root.addWidget(self.panel)

        panel_layout = QVBoxLayout(self.panel)
        panel_layout.setContentsMargins(0, 0, 0, 0)
        panel_layout.setSpacing(0)

        self.stack = QStackedWidget(self.panel)
        panel_layout.addWidget(self.stack)

        self.empty_state = EmptyStateWidget(self.stack)
        self.stack.addWidget(self.empty_state)

        self.scroll_area = QScrollArea(self.stack)
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.rows_container = QWidget()
        self.rows_container.setObjectName("fileListContainer")
        self.rows_layout = QVBoxLayout(self.rows_container)
        self.rows_layout.setContentsMargins(0, 0, 0, 0)
        self.rows_layout.setSpacing(0)
        self.rows_layout.setAlignment(Qt.AlignmentFlag.AlignTop)
        self.scroll_area.setWidget(self.rows_container)
        self.stack.addWidget(self.scroll_area)

        self._update_empty_state()

    def _update_empty_state(self) -> None:
        self.stack.setCurrentWidget(self.empty_state if not self._rows else self.scroll_area)

    def add_file(self, path: Path | str) -> bool:
        """Add a ``.pdf`` file (case-insensitive) preserving insertion order.

        Returns ``True`` when the file was added; duplicates and non-PDF
        extensions are rejected without touching the filesystem.
        """
        try:
            candidate = Path(path)
        except TypeError:
            return False
        if candidate.suffix.lower() != ".pdf":
            return False
        if candidate in self._rows:
            return False

        row = FileRowWidget(candidate, self.rows_container)
        row.info_requested.connect(self._on_row_info_requested)
        row.remove_requested.connect(self.remove_file)
        self._rows[candidate] = row
        self._statuses[candidate] = "pending"
        self._messages[candidate] = ""
        self.rows_layout.addWidget(row)
        self._update_empty_state()
        self.files_changed.emit()
        return True

    def remove_file(self, path: Path | str) -> None:
        """Remove one file by path and emit ``files_changed``."""
        key = Path(path)
        row = self._rows.pop(key, None)
        if row is None:
            return
        self._statuses.pop(key, None)
        self._messages.pop(key, None)
        self.rows_layout.removeWidget(row)
        row.setParent(None)
        row.deleteLater()
        self._update_empty_state()
        self.files_changed.emit()

    def clear(self) -> None:
        """Remove every file and emit ``files_changed``."""
        for row in self._rows.values():
            self.rows_layout.removeWidget(row)
            row.setParent(None)
            row.deleteLater()
        self._rows.clear()
        self._statuses.clear()
        self._messages.clear()
        self._update_empty_state()
        self.files_changed.emit()

    def get_files(self) -> list[Path]:
        """Return the listed paths in insertion order."""
        return list(self._rows.keys())

    def get_file_count(self) -> int:
        return len(self._rows)

    def get_unsigned_files(self) -> list[Path]:
        return [path for path in self._rows if self._statuses.get(path, "pending") == "pending"]

    def get_signed_count(self) -> int:
        return sum(1 for path in self._rows if self._statuses.get(path) == "signed")

    def update_file_status(
        self,
        path: Path | str,
        status: str,
        message: str = "",
    ) -> None:
        """Update the badge and message for an existing row."""
        key = Path(path)
        row = self._rows.get(key)
        if row is None:
            logger.debug(f"Ignoring status update for unknown file: {path}")
            return
        self._statuses[key] = status
        self._messages[key] = message
        row.set_status(status, message)

    def get_status(self, path: Path | str) -> str:
        try:
            key = Path(path)
        except TypeError:
            return ""
        return self._statuses.get(key, "")

    def get_message(self, path: Path | str) -> str:
        try:
            key = Path(path)
        except TypeError:
            return ""
        return self._messages.get(key, "")

    def set_progress(
        self,
        path_or_name: Path | str,
        status: str,
        message: str = "",
    ) -> None:
        """Update a row by exact path, path string or basename."""
        target: Path | None = None
        if isinstance(path_or_name, Path):
            if path_or_name in self._rows:
                target = path_or_name
            else:
                target = self._find_by_name(path_or_name.name)
        else:
            candidate = Path(str(path_or_name))
            if candidate in self._rows:
                target = candidate
            else:
                target = self._find_by_name(candidate.name)
        if target is not None:
            self.update_file_status(target, status, message)

    def _find_by_name(self, name: str) -> Path | None:
        for file_path in self._rows:
            if file_path.name == name:
                return file_path
        return None

    @Slot(object)
    def _on_row_info_requested(self, path: Path) -> None:
        self.info_requested.emit(path)

    def _set_drag_active(self, active: bool) -> None:
        for widget in (self, self.panel, self.empty_state):
            if widget.property("dragActive") != active:
                widget.setProperty("dragActive", active)
                _repolish(widget)

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:  # noqa: N802 - Qt override
        if extract_local_paths(event.mimeData()):
            self._set_drag_active(True)
            event.acceptProposedAction()
        else:
            self._set_drag_active(False)
            event.ignore()

    def dragMoveEvent(self, event: QDragMoveEvent) -> None:  # noqa: N802 - Qt override
        if extract_local_paths(event.mimeData()):
            self._set_drag_active(True)
            event.acceptProposedAction()
        else:
            self._set_drag_active(False)
            event.ignore()

    def dragLeaveEvent(self, event: QDragLeaveEvent) -> None:  # noqa: N802 - Qt override
        self._set_drag_active(False)
        super().dragLeaveEvent(event)

    def dropEvent(self, event: QDropEvent) -> None:  # noqa: N802 - Qt override
        paths = extract_local_paths(event.mimeData())
        self._set_drag_active(False)
        if not paths:
            event.ignore()
            return
        event.acceptProposedAction()
        self.files_dropped.emit(paths)
