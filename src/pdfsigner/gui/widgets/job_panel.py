"""Inline job progress and result panel for the signing desk.

The panel replaces the modal progress dialog for the main window: it shows
an idle hint, live progress with cancellation while a batch runs, and an
inline result with an optional "Open folder" action when it finishes.
"""

from __future__ import annotations

from pathlib import Path

from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QFrame,
    QHBoxLayout,
    QLabel,
    QProgressBar,
    QPushButton,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.gui import icons
from pdfsigner.gui.components import IconLabel, repolish
from pdfsigner.i18n import _

_VALID_TONES = ("success", "warning", "error", "info")

_TONE_ICONS: dict[str, tuple[str, str]] = {
    "success": ("check", "success"),
    "warning": ("alert-triangle", "warning"),
    "error": ("alert-triangle", "error"),
    "info": ("info", "info"),
}

_TONE_TITLES: dict[str, str] = {
    "success": "Completed",
    "warning": "Needs attention",
    "error": "Failed",
    "info": "Information",
}

_DEFAULT_IDLE_HINT = "Signing and validation progress will appear here."


class JobPanel(QFrame):
    """Inline panel showing the progress and result of a batch operation.

    Signals:
        cancel_requested: emitted when the user presses Cancel while busy.
        open_folder_requested: emitted with the output :class:`Path` when the
            user presses Open folder after a successful job.
        dismissed: emitted when the user dismisses a finished result.
    """

    cancel_requested = Signal()
    open_folder_requested = Signal(object)
    save_receipt_requested = Signal()
    dismissed = Signal()

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("jobPanel")
        self.setProperty("status", "idle")
        self.setAccessibleName(_("Job status"))
        self.setAccessibleDescription(
            _("Progress and result of the current signing or validation task")
        )
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)

        self.busy = False
        self.status = "idle"
        self._folder: Path | None = None
        self._active_title = ""
        self._cancellable = False
        self.receipt_available = False

        self._build_ui()
        self.show_idle()

    # ------------------------------------------------------------------ UI

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(12, 8, 12, 8)
        root.setSpacing(6)

        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 0)
        header.setSpacing(8)

        self.icon_label = IconLabel("info", tone="muted", size=18, parent=self)
        header.addWidget(self.icon_label, 0, Qt.AlignmentFlag.AlignTop)

        self.title_label = QLabel(self)
        self.title_label.setObjectName("fieldLabel")
        self.title_label.setWordWrap(True)
        self.title_label.setTextFormat(Qt.TextFormat.PlainText)
        self.title_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        header.addWidget(self.title_label, 1, Qt.AlignmentFlag.AlignVCenter)

        self.dismiss_button = QToolButton(self)
        self.dismiss_button.setObjectName("iconButton")
        self.dismiss_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        icons.apply_icon(self.dismiss_button, "x", tone="muted", size=16)
        self.dismiss_button.setAccessibleName(_("Dismiss job result"))
        self.dismiss_button.setAccessibleDescription(_("Hide the finished job result"))
        self.dismiss_button.setToolTip(_("Dismiss job result"))
        self.dismiss_button.clicked.connect(self._on_dismiss_clicked)
        header.addWidget(self.dismiss_button, 0, Qt.AlignmentFlag.AlignTop)
        root.addLayout(header)

        self.message_label = QLabel(self)
        self.message_label.setObjectName("caption")
        self.message_label.setWordWrap(True)
        self.message_label.setTextFormat(Qt.TextFormat.PlainText)
        self.message_label.setMinimumWidth(0)
        root.addWidget(self.message_label)

        self.warnings_label = QLabel(self)
        self.warnings_label.setObjectName("caption")
        self.warnings_label.setProperty("warning", True)
        self.warnings_label.setAccessibleName(_("Warnings"))
        self.warnings_label.setWordWrap(True)
        self.warnings_label.setTextFormat(Qt.TextFormat.PlainText)
        self.warnings_label.setMinimumWidth(0)
        self.warnings_label.setVisible(False)
        root.addWidget(self.warnings_label)

        self.progress_bar = QProgressBar(self)
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setAccessibleName(_("Job progress"))
        self.progress_bar.setAccessibleDescription(
            _("Progress of the current signing or validation task")
        )
        root.addWidget(self.progress_bar)

        actions = QHBoxLayout()
        actions.setContentsMargins(0, 0, 0, 0)
        actions.setSpacing(6)

        self.open_folder_button = QPushButton(_("Open folder"), self)
        self.open_folder_button.setObjectName("ghostButton")
        icons.apply_icon(self.open_folder_button, "folder-open", tone="ink", size=16)
        self.open_folder_button.setAccessibleName(_("Open output folder"))
        self.open_folder_button.setAccessibleDescription(
            _("Show the folder containing the signed PDF files")
        )
        self.open_folder_button.setToolTip(_("Open the folder containing the signed files"))
        self.open_folder_button.clicked.connect(self._on_open_folder_clicked)
        actions.addWidget(self.open_folder_button)

        self.save_receipt_button = QPushButton(_("Save verification receipt…"), self)
        self.save_receipt_button.setObjectName("receiptButton")
        self.save_receipt_button.setProperty("variant", "ghost")
        icons.apply_icon(self.save_receipt_button, "download", tone="ink", size=16)
        self.save_receipt_button.setAccessibleName(_("Save verification receipt…"))
        self.save_receipt_button.setAccessibleDescription(
            _("Save a separate verification receipt PDF for the last verified signed file")
        )
        self.save_receipt_button.setToolTip(
            _("Save a separate verification receipt PDF for the last verified signed file")
        )
        self.save_receipt_button.clicked.connect(self._on_save_receipt_clicked)
        self.save_receipt_button.setVisible(False)
        self.save_receipt_button.setEnabled(False)
        actions.addWidget(self.save_receipt_button)

        actions.addStretch(1)

        self.cancel_button = QPushButton(_("Cancel"), self)
        self.cancel_button.setObjectName("ghostButton")
        icons.apply_icon(self.cancel_button, "x", tone="ink", size=16)
        self.cancel_button.setAccessibleName(_("Cancel job"))
        self.cancel_button.setAccessibleDescription(_("Stop the current operation"))
        self.cancel_button.setToolTip(_("Cancel the current operation"))
        self.cancel_button.clicked.connect(self._on_cancel_clicked)
        actions.addWidget(self.cancel_button)
        root.addLayout(actions)

    # --------------------------------------------------------------- state

    def _set_state(self, logical_status: str, visual_status: str) -> None:
        self.status = logical_status
        if self.property("status") != visual_status:
            self.setProperty("status", visual_status)
            repolish(self)

    def _set_icon(self, name: str, tone: str) -> None:
        self.icon_label.set_icon(name, tone=tone, size=18)

    def show_idle(self, text: str = "", *, tooltip: str | None = None) -> None:
        """Show the idle hint (or a readiness hint when ``text`` is given)."""
        self.busy = False
        self._folder = None
        self._active_title = ""
        self.title_label.setText(_("No active job"))
        self._set_icon("info", "muted")
        hint = text.strip() if text and text.strip() else _(_DEFAULT_IDLE_HINT)
        self.message_label.setText(hint)
        self.message_label.setToolTip(tooltip or "")
        self.message_label.setAccessibleDescription(tooltip or hint)
        self._clear_warnings()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setVisible(False)
        self._cancellable = False
        self.cancel_button.setVisible(False)
        self.cancel_button.setEnabled(True)
        self.open_folder_button.setVisible(False)
        self.save_receipt_button.setVisible(False)
        self.save_receipt_button.setEnabled(False)
        self.receipt_available = False
        self.dismiss_button.setVisible(False)
        self.setAccessibleDescription(tooltip or hint)
        self._set_state("idle", "idle")

    def start(self, title: str, total: int, *, cancellable: bool = True) -> None:
        """Enter the busy state with a title and file total.

        ``cancellable`` controls whether the Cancel action is offered. Jobs
        whose worker cannot be cancelled (for example validation) pass
        ``False`` so the button is hidden and clicks are ignored.
        """
        self.busy = True
        self._cancellable = cancellable
        self._folder = None
        self._active_title = title
        self.title_label.setText(title)
        self._set_icon("clock", "info")
        count = max(0, int(total))
        if count > 0:
            self.message_label.setText(_("Preparing {} file(s)…").format(count))
        else:
            self.message_label.setText(_("Preparing…"))
        self._clear_warnings()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setProperty("status", "info")
        repolish(self.progress_bar)
        self.progress_bar.setVisible(True)
        self.cancel_button.setVisible(cancellable)
        self.cancel_button.setEnabled(True)
        self.open_folder_button.setVisible(False)
        self.save_receipt_button.setVisible(False)
        self.save_receipt_button.setEnabled(False)
        self.receipt_available = False
        self.dismiss_button.setVisible(False)
        self.setAccessibleDescription(title)
        self._set_state("busy", "busy")

    def set_progress(self, percent: int, text: str = "") -> None:
        """Update the progress bar and optional status text."""
        clamped = max(0, min(100, int(percent)))
        if self.progress_bar.minimum() == 0 and self.progress_bar.maximum() == 0:
            self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(clamped)
        if text:
            self.message_label.setText(text)
            self.setAccessibleDescription(text)

    def _clear_warnings(self) -> None:
        self.warnings_label.clear()
        self.warnings_label.setToolTip("")
        self.warnings_label.setAccessibleDescription("")
        self.warnings_label.setVisible(False)

    @staticmethod
    def _format_warning_summary(warnings: list[str]) -> str:
        unique: list[str] = []
        for raw in warnings:
            text = str(raw).strip()
            if text and text not in unique:
                unique.append(text)
        if not unique:
            return ""
        if len(unique) == 1:
            return _("Warning: {}").format(unique[0])
        return _("Warnings: {} (+{} more)").format(unique[0], len(unique) - 1)

    def finish(
        self,
        tone: str,
        message: str,
        folder: Path | None = None,
        status: str = "done",
        warnings: list[str] | None = None,
    ) -> None:
        """Enter a finished state with an icon, summary and optional folder."""
        if tone not in _VALID_TONES:
            raise ValueError(f"Unknown job tone: {tone!r}")
        self.busy = False
        self._folder = Path(folder) if folder is not None else None
        if not self._active_title:
            self.title_label.setText(_(_TONE_TITLES[tone]))
        self._active_title = ""
        icon_name, icon_tone = _TONE_ICONS[tone]
        self._set_icon(icon_name, icon_tone)
        self.message_label.setText(message)
        warning_texts: list[str] = []
        for raw in warnings or []:
            text = str(raw).strip()
            if text and text not in warning_texts:
                warning_texts.append(text)
        if warning_texts:
            summary = self._format_warning_summary(warning_texts)
            self.warnings_label.setText(summary)
            self.warnings_label.setToolTip("\n".join(warning_texts))
            self.warnings_label.setAccessibleDescription("\n".join(warning_texts))
            self.warnings_label.setVisible(True)
            self.setAccessibleDescription(f"{message}\n{summary}")
        else:
            self._clear_warnings()
            self.setAccessibleDescription(message)
        if tone == "success":
            self.progress_bar.setValue(100)
        self.progress_bar.setVisible(False)
        self._cancellable = False
        self.cancel_button.setVisible(False)
        self.cancel_button.setEnabled(True)
        self.open_folder_button.setVisible(self._folder is not None)
        self.open_folder_button.setEnabled(self._folder is not None)
        self.save_receipt_button.setVisible(False)
        self.save_receipt_button.setEnabled(False)
        self.receipt_available = False
        self.dismiss_button.setVisible(True)
        self._set_state(status, tone)

    def set_receipt_available(self, available: bool) -> None:
        """Show or hide the verification receipt action for this result."""
        self.receipt_available = bool(available)
        self.save_receipt_button.setVisible(self.receipt_available)
        self.save_receipt_button.setEnabled(self.receipt_available)

    def reset(self) -> None:
        """Return the panel to its idle hint state."""
        self.show_idle()

    # ------------------------------------------------------------- handlers

    def _on_cancel_clicked(self, _checked: bool = False) -> None:
        if not self._cancellable:
            return
        self.cancel_button.setEnabled(False)
        self.cancel_requested.emit()

    def _on_open_folder_clicked(self, _checked: bool = False) -> None:
        if self._folder is not None:
            self.open_folder_requested.emit(self._folder)

    def _on_save_receipt_clicked(self, _checked: bool = False) -> None:
        if self.receipt_available:
            self.save_receipt_requested.emit()

    def _on_dismiss_clicked(self, _checked: bool = False) -> None:
        self.dismissed.emit()
