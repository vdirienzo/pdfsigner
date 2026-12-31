"""Progress dialog for batch PDF signing.

Shows overall progress, per-file status and action buttons while a batch is
being signed. The dialog is modal and cannot be dismissed until ``finish()``
is called with the final outcome.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from PySide6.QtCore import Qt, QUrl, Signal
from PySide6.QtGui import QCloseEvent, QDesktopServices
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.gui import icons
from pdfsigner.gui.components import IconLabel, repolish
from pdfsigner.gui.models import ProgressInfo, SignOutcome
from pdfsigner.gui.widgets.ui_kit import DialogHeader
from pdfsigner.i18n import _

STATUS_PENDING = "pending"
STATUS_PROCESSING = "processing"
STATUS_SIGNED = "signed"
STATUS_ERROR = "error"
STATUS_CANCELLED = "cancelled"

STATUS_ICONS: dict[str, tuple[str, str]] = {
    STATUS_PENDING: ("clock", "muted"),
    STATUS_PROCESSING: ("refresh", "info"),
    STATUS_SIGNED: ("check", "success"),
    STATUS_ERROR: ("alert-triangle", "error"),
    STATUS_CANCELLED: ("minus", "muted"),
}


def _status_accessible_text(status: str) -> str:
    """Return a translated accessible label for a row status."""
    labels = {
        STATUS_PENDING: _("Pending"),
        STATUS_PROCESSING: _("Signing in progress"),
        STATUS_SIGNED: _("Signed successfully"),
        STATUS_ERROR: _("Signing failed"),
        STATUS_CANCELLED: _("Cancelled"),
    }
    return labels.get(status, labels[STATUS_PENDING])


@dataclass
class _FileRow:
    """Widgets and state for a single file row in the progress list."""

    path: Path
    container: QFrame
    status_label: IconLabel
    name_label: QLabel
    output_label: QLabel
    folder_button: QPushButton
    output_icon: IconLabel
    output_container: QWidget
    status: str = STATUS_PENDING
    output_path: Path | None = None


class ProgressDialog(QDialog):
    """Modal dialog showing batch signing progress and results."""

    cancel_requested = Signal()

    def __init__(
        self,
        parent: QWidget | None = None,
        files: list[Path] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(_("Signing documents…"))
        self.setModal(True)
        self.resize(620, 470)
        self.setMinimumSize(480, 360)

        self._files: list[Path] = [Path(path) for path in (files or [])]
        self._finished = False
        self._cancelled = False
        self._current_percentage = 0
        self._status = STATUS_PENDING
        self._outcome: SignOutcome | None = None
        self._rows_by_path: dict[Path, _FileRow] = {}
        self._rows_by_name: dict[str, list[_FileRow]] = {}
        self.file_rows = self._rows_by_path

        self._build_ui()
        self._populate_rows()
        self.rows: list[_FileRow] = list(self._rows_by_path.values())

    @property
    def status(self) -> str:
        """Current overall status (pending/processing/signed/error/cancelled)."""
        return self._status

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 20, 22, 16)
        root.setSpacing(12)

        self.header = DialogHeader(
            _("Signing documents"),
            _("Keep the token connected while files are signed."),
            self,
        )
        root.addWidget(self.header)

        status_row = QHBoxLayout()
        status_row.setContentsMargins(0, 0, 0, 0)
        status_row.setSpacing(10)

        self.status_label = QLabel(_("Preparing..."), self)
        self.status_label.setObjectName("sectionTitle")
        self.status_label.setProperty("status", STATUS_PENDING)
        self.status_label.setWordWrap(True)
        self.status_label.setAccessibleName(_("Signing status"))
        status_row.addWidget(self.status_label, 1)

        self.progress_count_label = QLabel("", self)
        self.progress_count_label.setObjectName("caption")
        self.progress_count_label.setAlignment(
            Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter
        )
        self.progress_count_label.setAccessibleName(_("Progress count"))
        status_row.addWidget(self.progress_count_label)
        root.addLayout(status_row)

        self.progress_bar = QProgressBar(self)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setAccessibleName(_("Signing progress"))
        root.addWidget(self.progress_bar)

        self.scroll_area = QScrollArea(self)
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)

        self.file_list_widget = QWidget()
        self.file_list_layout = QVBoxLayout(self.file_list_widget)
        self.file_list_layout.setContentsMargins(0, 0, 0, 0)
        self.file_list_layout.setSpacing(8)
        self.file_list_layout.addStretch(1)
        self.scroll_area.setWidget(self.file_list_widget)
        root.addWidget(self.scroll_area, 1)

        footer = QFrame(self)
        footer.setObjectName("dialogFooter")
        buttons = QHBoxLayout(footer)
        buttons.setContentsMargins(0, 12, 0, 0)
        buttons.setSpacing(8)
        buttons.addStretch(1)
        self.cancel_button = QPushButton(_("Cancel"), footer)
        self.cancel_button.setObjectName("cancelButton")
        self.cancel_button.setAccessibleName(_("Cancel signing"))
        icons.apply_icon(self.cancel_button, "x", tone="ink", size=16)
        self.cancel_button.clicked.connect(self._on_action_clicked)
        buttons.addWidget(self.cancel_button)
        root.addWidget(footer)

    def _populate_rows(self) -> None:
        for path in self._files:
            row = self._create_file_row(path)
            self._rows_by_path[path] = row
            self._rows_by_name.setdefault(path.name, []).append(row)
            # Insert before the trailing stretch so rows stay top-aligned.
            self.file_list_layout.insertWidget(self.file_list_layout.count() - 1, row.container)

        if not self._files:
            empty_label = QLabel(_("No files selected."), self.file_list_widget)
            empty_label.setObjectName("muted")
            self.file_list_layout.insertWidget(
                self.file_list_layout.count() - 1,
                empty_label,
            )

        self._update_progress_count(0, len(self._files))

    def _create_file_row(self, path: Path) -> _FileRow:
        container = QFrame(self.file_list_widget)
        container.setObjectName("insetCard")
        layout = QHBoxLayout(container)
        layout.setContentsMargins(10, 8, 10, 8)
        layout.setSpacing(10)

        icon_name, icon_tone = STATUS_ICONS[STATUS_PENDING]
        status_label = IconLabel(
            icon_name,
            icon_tone,
            14,
            container,
            accessible_name=_status_accessible_text(STATUS_PENDING),
        )
        status_label.setObjectName("statusBadge")
        status_label.setProperty("status", STATUS_PENDING)
        status_label.setToolTip(_status_accessible_text(STATUS_PENDING))
        status_label.setFixedSize(30, 26)
        repolish(status_label)
        layout.addWidget(status_label)

        name_box = QVBoxLayout()
        name_box.setContentsMargins(0, 0, 0, 0)
        name_box.setSpacing(2)

        name_label = QLabel(path.name, container)
        name_label.setObjectName("fileName")
        name_label.setToolTip(str(path))
        name_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        name_box.addWidget(name_label)

        output_container = QWidget(container)
        output_row = QHBoxLayout(output_container)
        output_row.setContentsMargins(0, 0, 0, 0)
        output_row.setSpacing(4)

        output_icon = IconLabel(
            "document-check",
            "success",
            14,
            output_container,
            accessible_name=_("Signed output"),
        )
        output_icon.setVisible(False)
        output_row.addWidget(output_icon, 0, Qt.AlignmentFlag.AlignVCenter)

        output_label = QLabel("", output_container)
        output_label.setObjectName("fileMeta")
        output_label.setWordWrap(False)
        output_label.setSizePolicy(QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred)
        output_label.setVisible(False)
        output_row.addWidget(output_label, 1)
        output_container.setVisible(False)
        name_box.addWidget(output_container)

        layout.addLayout(name_box, 1)

        folder_button = QPushButton(container)
        folder_button.setObjectName("ghostButton")
        icons.apply_icon(folder_button, "folder-open", tone="ink", size=16)
        folder_button.setToolTip(_("Open containing folder"))
        folder_button.setAccessibleName(_("Open folder"))
        folder_button.setFixedSize(42, 36)
        folder_button.setVisible(False)
        layout.addWidget(folder_button)

        row = _FileRow(
            path=path,
            container=container,
            status_label=status_label,
            name_label=name_label,
            output_label=output_label,
            folder_button=folder_button,
            output_icon=output_icon,
            output_container=output_container,
        )
        folder_button.clicked.connect(lambda _checked=False, r=row: self._open_folder(r))
        return row

    # ------------------------------------------------------------------
    # Row lookup and state helpers
    # ------------------------------------------------------------------
    def _resolve_row(self, path_or_name: Path | str | None) -> _FileRow | None:
        if path_or_name is None:
            return None

        if isinstance(path_or_name, Path):
            row = self._rows_by_path.get(path_or_name)
            if row is not None:
                return row
            matches = self._rows_by_name.get(path_or_name.name, [])
            return matches[0] if len(matches) == 1 else None

        name = str(path_or_name)
        row = self._rows_by_path.get(Path(name))
        if row is not None:
            return row
        matches = self._rows_by_name.get(Path(name).name, [])
        if len(matches) == 1:
            return matches[0]
        return matches[0] if matches else None

    def _set_row_status(self, row: _FileRow, status: str) -> None:
        row.status = status
        icon_name, icon_tone = STATUS_ICONS.get(status, STATUS_ICONS[STATUS_PENDING])
        accessible_text = _status_accessible_text(status)
        row.status_label.set_icon(icon_name, icon_tone, 14)
        row.status_label.setFixedSize(30, 26)
        row.status_label.setProperty("status", status)
        row.status_label.setAccessibleName(accessible_text)
        row.status_label.setToolTip(accessible_text)
        repolish(row.status_label)
        if status != STATUS_SIGNED:
            row.folder_button.setVisible(False)

    def _set_status_state(self, text: str, status: str) -> None:
        self._status = status
        self.status_label.setText(text)
        self.status_label.setProperty("status", status)
        repolish(self.status_label)

    def _set_status_text(self, text: str) -> None:
        self._set_status_state(text, self._status)

    def _set_progress_status(self, status: str | None) -> None:
        if status is None:
            self.progress_bar.setProperty("status", None)
        else:
            self.progress_bar.setProperty("status", status)
        repolish(self.progress_bar)

    def _update_progress_count(self, done: int, total: int) -> None:
        if total <= 0:
            self.progress_count_label.setText("")
            return
        clamped = max(0, min(total, done))
        self.progress_count_label.setText(_("{} of {}").format(clamped, total))

    def _set_progress_value(self, percentage: int) -> None:
        self._current_percentage = max(0, min(100, percentage))
        self.progress_bar.setValue(self._current_percentage)

    def _open_folder(self, row: _FileRow) -> None:
        if row.output_path is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(row.output_path.parent)))

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def set_progress(self, progress: ProgressInfo) -> None:
        """Update the progress bar, status text and current file row."""
        if self._finished:
            return

        self._set_progress_value(int(progress.percentage))
        total = int(progress.total) if int(progress.total) > 0 else len(self._files)
        self._update_progress_count(int(progress.done), total)

        if progress.current_file:
            self._set_status_state(
                _("Signing: {}").format(progress.current_file),
                STATUS_PROCESSING,
            )
        else:
            self._set_status_state(_("Completed"), STATUS_PROCESSING)

        key: Path | str | None = progress.current_path
        if key is None and progress.current_file:
            key = progress.current_file
        row = self._resolve_row(key)
        if row is not None and row.status not in (
            STATUS_SIGNED,
            STATUS_ERROR,
            STATUS_CANCELLED,
        ):
            for other in self._rows_by_path.values():
                if other is not row and other.status == STATUS_PROCESSING:
                    self._set_row_status(other, STATUS_PENDING)
            self._set_row_status(row, STATUS_PROCESSING)

    def mark_file_complete(
        self,
        path_or_name: Path | str,
        success: bool,
        output_path: Path | None = None,
        message: str | None = None,
    ) -> None:
        """Mark a single row as signed or failed."""
        row = self._resolve_row(path_or_name)
        if row is None:
            return

        if success:
            self._set_row_status(row, STATUS_SIGNED)
            row.output_path = Path(output_path) if output_path is not None else None
            if row.output_path is not None:
                row.output_label.setText(str(row.output_path))
                row.output_label.setToolTip(str(row.output_path))
                row.output_label.setVisible(True)
                row.output_icon.set_icon("document-check", "success", 14)
                row.output_icon.setProperty("status", STATUS_SIGNED)
                row.output_icon.setAccessibleName(_("Signed output"))
                row.output_icon.setVisible(True)
                row.output_container.setVisible(True)
                repolish(row.output_icon)
                row.folder_button.setVisible(True)
            else:
                row.output_label.setVisible(False)
                row.output_icon.setVisible(False)
                row.output_container.setVisible(False)
                row.folder_button.setVisible(False)
        else:
            self._set_row_status(row, STATUS_ERROR)
            row.output_path = None
            row.folder_button.setVisible(False)
            if message:
                row.output_label.setText(message)
                row.output_label.setToolTip(message)
                row.output_label.setVisible(True)
                row.output_icon.set_icon("alert-triangle", "error", 14)
                row.output_icon.setProperty("status", STATUS_ERROR)
                row.output_icon.setAccessibleName(_("Signing error"))
                row.output_icon.setVisible(True)
                row.output_container.setVisible(True)
                repolish(row.output_icon)
            else:
                row.output_label.setVisible(False)
                row.output_icon.setVisible(False)
                row.output_container.setVisible(False)

    def finish(self, outcome: SignOutcome) -> None:
        """Apply the final batch outcome and allow the dialog to be closed."""
        if self._finished:
            return

        self._finished = True
        self._outcome = outcome
        self._cancelled = self._cancelled or bool(outcome.cancelled)

        for result in outcome.results:
            self.mark_file_complete(
                result.input_path,
                result.success,
                output_path=result.output_path if result.success else None,
                message=None if result.success else result.error,
            )

        total = int(outcome.total) if int(outcome.total) > 0 else len(self._files)
        if outcome.cancelled:
            for row in self._rows_by_path.values():
                if row.status not in (STATUS_SIGNED, STATUS_ERROR):
                    self._set_row_status(row, STATUS_CANCELLED)
                    row.output_path = None
                    row.output_label.setVisible(False)
                    row.output_icon.setVisible(False)
                    row.output_container.setVisible(False)
            self.progress_bar.setValue(self._current_percentage)
            self._set_status_state(_("Signing cancelled"), STATUS_CANCELLED)
            self._set_progress_status("warning")
            self._update_progress_count(int(outcome.successful) + int(outcome.failed), total)
        else:
            self._set_progress_value(100)
            has_failures = outcome.failed > 0 or any(not r.success for r in outcome.results)
            if has_failures:
                self._set_status_state(_("Completed with errors"), STATUS_ERROR)
                self._set_progress_status("error")
            else:
                self._set_status_state(_("Completed"), STATUS_SIGNED)
                self._set_progress_status("success")
            self._update_progress_count(total, total)

        self.setWindowTitle(_("Signing completed"))
        self.header.title_label.setText(_("Signing completed"))
        self.header.subtitle_label.setText(_("Review the outcome and open the signed files."))
        self.header.subtitle_label.setVisible(True)
        self.cancel_button.setText(_("Close"))
        self.cancel_button.setAccessibleName(_("Close"))
        self.cancel_button.setEnabled(True)

    def is_finished(self) -> bool:
        """Return True once ``finish()`` has been called."""
        return self._finished

    def is_cancelled(self) -> bool:
        """Return True if cancellation was requested or reported."""
        return self._cancelled

    # Aliases kept close to the old dialog vocabulary.
    update_progress = set_progress
    show_result = finish

    # ------------------------------------------------------------------
    # Event handlers
    # ------------------------------------------------------------------
    def _on_action_clicked(self) -> None:
        if self._finished:
            self.accept()
            return
        if self._cancelled:
            return
        self._cancelled = True
        self.cancel_button.setEnabled(False)
        self._set_status_state(_("Cancelling…"), STATUS_CANCELLED)
        self.cancel_requested.emit()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt override
        if not self._finished:
            event.ignore()
            return
        event.accept()

    def reject(self) -> None:
        if not self._finished:
            return
        super().reject()
