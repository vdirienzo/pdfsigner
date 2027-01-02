"""Reusable Qt dialog for requesting a secret password.

Used for PKCS#12 certificate passwords and, later, encrypted PDFs. The
entered value is only kept in the dialog while it is open and is never
written to disk or logged.
"""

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


class PasswordDialog(QDialog):
    """Modal password entry dialog with masking, visibility toggle and error."""

    def __init__(
        self,
        parent: QWidget | None = None,
        *,
        title: str,
        message: str,
        placeholder: str = "",
        error: str | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setModal(True)
        self.setMinimumWidth(440)
        self.resize(480, 300)
        self.setAccessibleName(title)
        self.setAccessibleDescription(message)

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
            accessible_name=_("Secure password entry"),
        )
        self.brand_tile.setObjectName("brandTile")
        self.brand_tile.setFixedSize(44, 44)
        header_row.addWidget(self.brand_tile)

        self.header = DialogHeader(title, "", self)
        header_row.addWidget(self.header, 1)
        layout.addLayout(header_row)

        self.message_label = QLabel(message, self)
        self.message_label.setObjectName("signingSummary")
        self.message_label.setWordWrap(True)
        self.message_label.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        layout.addWidget(self.message_label)

        self.password_entry = QLineEdit(self)
        self.password_entry.setObjectName("password_entry")
        self.password_entry.setEchoMode(QLineEdit.EchoMode.Password)
        if placeholder:
            self.password_entry.setPlaceholderText(placeholder)
        self.password_entry.setAccessibleName(_("Password"))
        self.password_entry.setAccessibleDescription(message)
        self.password_entry.setMinimumHeight(42)
        self.lock_action = QAction(_("Password"), self)
        icons.apply_icon(self.lock_action, "lock", tone="faint", size=16)
        self.password_entry.addAction(self.lock_action, QLineEdit.ActionPosition.LeadingPosition)
        for line_button in self.password_entry.findChildren(QToolButton):
            if not line_button.accessibleName():
                line_button.setAccessibleName(_("Password"))
        entry_font = self.password_entry.font()
        entry_font.setPointSizeF(max(entry_font.pointSizeF(), 14.0))
        self.password_entry.setFont(entry_font)
        layout.addWidget(self.password_entry)
        self.password_input = self.password_entry

        options_row = QHBoxLayout()
        options_row.setContentsMargins(2, 0, 2, 0)
        options_row.setSpacing(10)
        self.show_password_toggle = QCheckBox(_("Show password"), self)
        self.show_password_toggle.setAccessibleName(_("Show password"))
        self.show_password_toggle.setAccessibleDescription(_("Reveal the password characters"))
        icons.apply_icon(self.show_password_toggle, "eye", tone="muted", size=16)
        self.show_password_check = self.show_password_toggle
        options_row.addWidget(self.show_password_toggle)
        options_row.addStretch(1)
        layout.addLayout(options_row)

        self.error_label = QLabel(self)
        self.error_label.setObjectName("errorText")
        self.error_label.setProperty("error", True)
        self.error_label.setWordWrap(True)
        self.error_label.setAccessibleName(_("Error message"))
        self.error_label.setVisible(False)
        if error:
            self.error_label.setText(error)
            self.error_label.setVisible(True)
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

        self.ok_button = QPushButton(_("OK"), footer)
        self.accept_button = self.ok_button
        self.ok_button.setObjectName("primaryButton")
        self.ok_button.setAccessibleName(_("Confirm password"))
        self.ok_button.setAccessibleDescription(_("Submit the entered password"))
        icons.apply_icon(self.ok_button, "check", tone="on_accent", size=16)
        self.ok_button.setDefault(True)
        self.ok_button.setAutoDefault(True)
        footer_layout.addWidget(self.ok_button)
        layout.addWidget(footer)

        self.show_password_toggle.toggled.connect(self._on_toggle_visibility)
        self.password_entry.textChanged.connect(self._on_text_changed)
        self.password_entry.returnPressed.connect(self.accept)
        self.ok_button.clicked.connect(self.accept)
        self.cancel_button.clicked.connect(self.reject)

        self.password_entry.setFocus()
        if error:
            self.password_entry.selectAll()

    # -- Slots -----------------------------------------------------------

    def _on_toggle_visibility(self, checked: bool) -> None:
        mode = QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        self.password_entry.setEchoMode(mode)
        if checked:
            icons.apply_icon(self.show_password_toggle, "eye-off", tone="muted", size=16)
            self.show_password_toggle.setAccessibleDescription(_("Hide the password characters"))
        else:
            icons.apply_icon(self.show_password_toggle, "eye", tone="muted", size=16)
            self.show_password_toggle.setAccessibleDescription(_("Reveal the password characters"))

    def _on_text_changed(self, _text: str) -> None:
        self.error_label.setVisible(False)

    # -- Public interface ------------------------------------------------

    def get_password(self) -> str:
        """Return the currently entered password."""
        return self.password_entry.text()

    @property
    def password(self) -> str:
        """Currently entered password."""
        return self.get_password()

    def show_error(self, message: str) -> None:
        """Display an inline error message and focus the password field."""
        self.error_label.setText(message)
        self.error_label.setVisible(True)
        self.password_entry.setFocus()
        self.password_entry.selectAll()

    def clear(self) -> None:
        """Clear the password field and reset visibility to masked."""
        self.password_entry.clear()
        self.password_entry.setEchoMode(QLineEdit.EchoMode.Password)
        if hasattr(self, "show_password_toggle"):
            self.show_password_toggle.blockSignals(True)
            try:
                self.show_password_toggle.setChecked(False)
            finally:
                self.show_password_toggle.blockSignals(False)
        self.error_label.clear()
        self.error_label.setVisible(False)

    def reject(self) -> None:  # noqa: D102 - Qt override
        # Drop any typed secret as soon as the user cancels.
        self.clear()
        super().reject()

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        self.password_entry.setFocus()

    @staticmethod
    def ask_password(
        parent: QWidget | None = None,
        *,
        title: str,
        message: str,
        placeholder: str = "",
        error: str | None = None,
    ) -> str | None:
        """Show the dialog and return the entered password or ``None``."""
        dialog = PasswordDialog(
            parent=parent,
            title=title,
            message=message,
            placeholder=placeholder,
            error=error,
        )
        result = dialog.exec()
        if result == QDialog.DialogCode.Accepted:
            password = dialog.get_password()
            dialog.clear()
            dialog.deleteLater()
            return password
        dialog.clear()
        dialog.deleteLater()
        return None


def ask_password(
    parent: QWidget | None = None,
    *,
    title: str,
    message: str,
    placeholder: str = "",
    error: str | None = None,
) -> str | None:
    """Show the password dialog and return the entered password or ``None``."""
    return PasswordDialog.ask_password(
        parent=parent,
        title=title,
        message=message,
        placeholder=placeholder,
        error=error,
    )
