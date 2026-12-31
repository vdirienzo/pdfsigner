"""Qt dialog for requesting the USB token PIN."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtGui import QAction, QShowEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.gui import icons
from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.widgets.ui_kit import DialogHeader
from pdfsigner.i18n import _

_DRY_RUN_PIN = "1234"


class PinDialog(QDialog):
    """Modal PIN entry dialog with visibility toggle and validation."""

    def __init__(
        self,
        parent: QWidget | None = None,
        title: str | None = None,
        message: str | None = None,
        attempts_remaining: int | None = None,
        dry_run: bool = False,
    ) -> None:
        super().__init__(parent)
        self._dry_run = dry_run
        resolved_title = title if title is not None else _("Enter Token PIN")
        resolved_message = (
            message if message is not None else _("Enter the PIN of your USB token to sign:")
        )
        self.setWindowTitle(resolved_title)
        self.setModal(True)
        self.setMinimumWidth(420)
        self.resize(460, 300)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 16)
        layout.setSpacing(10)

        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(12)

        self.brand_tile = IconLabel(
            "lock",
            "accent",
            26,
            self,
            accessible_name=_("Secure PIN entry"),
        )
        self.brand_tile.setObjectName("brandTile")
        self.brand_tile.setFixedSize(44, 44)
        header_row.addWidget(self.brand_tile)

        self.header = DialogHeader(resolved_title, _("USB token signature"), self)
        header_row.addWidget(self.header, 1)
        layout.addLayout(header_row)

        self.message_label = QLabel(resolved_message, self)
        self.message_label.setObjectName("signingSummary")
        self.message_label.setWordWrap(True)
        self.message_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self.message_label)

        if dry_run:
            self.dry_run_hint = QLabel(
                _("Simulation mode (dry-run): any non-empty PIN is accepted."),
                self,
            )
            self.dry_run_hint.setObjectName("dryRunBadge")
            self.dry_run_hint.setWordWrap(True)
            self.dry_run_hint.setAccessibleName(_("Simulation mode"))
            layout.addWidget(self.dry_run_hint)

        self.pin_entry = QLineEdit(self)
        self.pin_entry.setObjectName("pin_entry")
        self.pin_entry.setEchoMode(QLineEdit.EchoMode.Password)
        self.pin_entry.setPlaceholderText(_("Token PIN"))
        self.pin_entry.setAccessibleName(_("PIN entry"))
        self.pin_entry.setAccessibleDescription(_("Enter your token PIN to sign documents"))
        self.pin_entry.setMinimumHeight(42)
        self.lock_action = QAction(_("Token PIN"), self)
        icons.apply_icon(self.lock_action, "lock", tone="faint", size=16)
        self.pin_entry.addAction(self.lock_action, QLineEdit.ActionPosition.LeadingPosition)
        for line_button in self.pin_entry.findChildren(QToolButton):
            if not line_button.accessibleName():
                line_button.setAccessibleName(_("Token PIN"))
        pin_font = self.pin_entry.font()
        pin_font.setPointSizeF(max(pin_font.pointSizeF(), 14.0))
        self.pin_entry.setFont(pin_font)
        layout.addWidget(self.pin_entry)

        self.attempts_label: QLabel | None = None
        if attempts_remaining is not None:
            attempts = max(0, int(attempts_remaining))
            self.attempts_label = QLabel(
                _("Attempts remaining: {}").format(attempts),
                self,
            )
            self.attempts_label.setObjectName("errorText" if attempts <= 2 else "caption")
            self.attempts_label.setAccessibleName(_("Attempts remaining"))

        options_row = QHBoxLayout()
        options_row.setContentsMargins(2, 0, 2, 0)
        options_row.setSpacing(10)
        self.show_pin_toggle = QCheckBox(_("Show PIN"), self)
        self.show_pin_toggle.setAccessibleName(_("Show PIN"))
        self.show_pin_toggle.setAccessibleDescription(_("Reveal the PIN characters"))
        icons.apply_icon(self.show_pin_toggle, "eye", tone="muted", size=16)
        self.show_pin_check = self.show_pin_toggle
        options_row.addWidget(self.show_pin_toggle)
        options_row.addStretch(1)
        if self.attempts_label is not None:
            options_row.addWidget(self.attempts_label)
        layout.addLayout(options_row)

        self.error_label = QLabel(self)
        self.error_label.setObjectName("errorText")
        self.error_label.setProperty("error", True)
        self.error_label.setWordWrap(True)
        self.error_label.setAccessibleName(_("Error message"))
        self.error_label.setVisible(False)
        layout.addWidget(self.error_label)

        layout.addStretch(1)

        footer = QFrame(self)
        footer.setObjectName("dialogFooter")
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(0, 10, 0, 0)
        footer_layout.setSpacing(8)

        footer_layout.addStretch(1)
        self.cancel_button = QPushButton(_("Cancel"), footer)
        self.cancel_button.setObjectName("ghostButton")
        self.cancel_button.setAutoDefault(False)
        self.cancel_button.setDefault(False)
        self.cancel_button.setAccessibleName(_("Cancel"))
        footer_layout.addWidget(self.cancel_button)

        self.ok_button = QPushButton(_("Continue"), footer)
        self.accept_button = self.ok_button
        self.ok_button.setObjectName("primaryButton")
        self.ok_button.setAccessibleName(_("Continue with PIN"))
        icons.apply_icon(self.ok_button, "arrow-right", tone="on_accent", size=16)
        self.ok_button.setDefault(True)
        self.ok_button.setAutoDefault(True)
        self.ok_button.setEnabled(False)
        footer_layout.addWidget(self.ok_button)
        layout.addWidget(footer)

        self.show_pin_toggle.toggled.connect(self._on_toggle_pin_visibility)
        self.pin_entry.textChanged.connect(self._on_text_changed)
        self.pin_entry.returnPressed.connect(self._on_return_pressed)
        self.ok_button.clicked.connect(self._handle_accept)
        self.cancel_button.clicked.connect(self.reject)

        if dry_run:
            self.pin_entry.setText(_DRY_RUN_PIN)
        self.pin_entry.setFocus()

    # -- Slots -----------------------------------------------------------

    def _on_toggle_pin_visibility(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self.pin_entry.setEchoMode(mode)
        if checked:
            icons.apply_icon(self.show_pin_toggle, "eye-off", tone="muted", size=16)
            self.show_pin_toggle.setAccessibleDescription(_("Hide the PIN characters"))
        else:
            icons.apply_icon(self.show_pin_toggle, "eye", tone="muted", size=16)
            self.show_pin_toggle.setAccessibleDescription(_("Reveal the PIN characters"))

    def _on_text_changed(self, _text: str) -> None:
        has_pin = bool(self.pin_entry.text())
        self.ok_button.setEnabled(has_pin)
        self.error_label.setVisible(False)

    def _on_return_pressed(self) -> None:
        if self.pin_entry.text():
            self.accept()

    def _handle_accept(self) -> None:
        self.accept()

    # -- Public interface ------------------------------------------------

    def get_pin(self) -> str:
        """Return the currently entered PIN."""
        return self.pin_entry.text()

    @property
    def pin(self) -> str:
        """Currently entered PIN."""
        return self.get_pin()

    def show_error(self, message: str) -> None:
        """Display an inline error message and focus the PIN field."""
        self.error_label.setText(message)
        self.error_label.setVisible(True)
        self.pin_entry.setFocus()
        self.pin_entry.selectAll()

    def clear(self) -> None:
        """Clear the PIN field."""
        self.pin_entry.clear()

    def accept(self) -> None:
        """Accept only when the PIN field is non-empty."""
        if not self.pin_entry.text():
            return
        super().accept()

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        self.pin_entry.setFocus()

    @staticmethod
    def ask_pin(
        parent: QWidget | None = None,
        message: str | None = None,
        attempts_remaining: int | None = None,
        dry_run: bool = False,
    ) -> str | None:
        """Show the PIN dialog and return the entered PIN or ``None``."""
        dialog = PinDialog(
            parent=parent,
            message=message,
            attempts_remaining=attempts_remaining,
            dry_run=dry_run,
        )
        result = dialog.exec()
        if result == QDialog.DialogCode.Accepted:
            return dialog.get_pin()
        return None


def ask_pin(
    parent: QWidget | None = None,
    message: str | None = None,
    attempts_remaining: int | None = None,
    dry_run: bool = False,
) -> str | None:
    """Show the PIN dialog and return the entered PIN or ``None``."""
    return PinDialog.ask_pin(
        parent=parent,
        message=message,
        attempts_remaining=attempts_remaining,
        dry_run=dry_run,
    )
