"""Qt dialog for resolving existing signed output files before signing."""

from __future__ import annotations

from enum import Enum
from pathlib import Path

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QListWidget,
    QListWidgetItem,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.gui import icons
from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.widgets.ui_kit import DialogHeader
from pdfsigner.i18n import _


class ConflictChoice(Enum):
    """Decision for pre-existing signed output files."""

    SAVE_COPY = "save_copy"
    REPLACE = "replace"
    CANCEL = "cancel"


class ConflictDialog(QDialog):
    """Ask how to handle existing signed output files.

    The default action is :attr:`ConflictChoice.SAVE_COPY`, which keeps every
    existing file and lets the signer pick the next numbered output name.
    """

    def __init__(
        self,
        parent: QWidget | None = None,
        paths: list[Path] | None = None,
    ) -> None:
        super().__init__(parent)
        self.paths = [Path(path) for path in (paths or [])]
        self._choice = ConflictChoice.SAVE_COPY

        self.setModal(True)
        self.setWindowTitle(_("Existing signed files"))
        self.setAccessibleName(_("Existing signed files"))
        self.setAccessibleDescription(
            _("Choose how to handle the existing signed files before signing continues.")
        )
        self.setMinimumWidth(520)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 16)
        layout.setSpacing(12)

        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(12)

        self.brand_tile = IconLabel(
            "alert-triangle",
            "warning",
            26,
            self,
            accessible_name=_("Existing signed files"),
        )
        self.brand_tile.setObjectName("brandTile")
        self.brand_tile.setFixedSize(44, 44)
        header_row.addWidget(self.brand_tile)
        self.header = DialogHeader(
            _("Signed output already exists"),
            _("Choose how to handle the existing signed files before signing continues."),
            self,
        )
        header_row.addWidget(self.header, 1)
        layout.addLayout(header_row)

        self.paths_label = QLabel(_("Existing files ({})").format(len(self.paths)), self)
        self.paths_label.setObjectName("fieldLabel")
        layout.addWidget(self.paths_label)

        self.path_list = QListWidget(self)
        self.path_list.setObjectName("conflictPathsList")
        self.path_list.setAccessibleName(_("Existing signed files"))
        self.path_list.setAccessibleDescription(
            _("Files that already exist and would be kept or replaced")
        )
        self.path_list.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.path_list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.path_list.setMaximumHeight(120)
        for path in self.paths:
            item = QListWidgetItem(path.name)
            item.setToolTip(str(path))
            self.path_list.addItem(item)
        layout.addWidget(self.path_list)

        self.apply_to_all_check = QCheckBox(
            _("Apply this choice to all conflicting files"),
            self,
        )
        self.apply_to_all_check.setObjectName("conflictApplyAllCheck")
        self.apply_to_all_check.setAccessibleName(_("Apply this choice to all conflicting files"))
        self.apply_to_all_check.setAccessibleDescription(
            _("Use the same decision for every conflicting file in this batch")
        )
        self.apply_to_all_check.setChecked(len(self.paths) > 1)
        self.apply_to_all_check.setVisible(len(self.paths) > 1)
        layout.addWidget(self.apply_to_all_check)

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
        self.cancel_button.setAccessibleName(_("Cancel signing"))
        self.cancel_button.setAccessibleDescription(_("Stop signing without changing any files"))
        icons.apply_icon(self.cancel_button, "x", tone="ink", size=16)
        self.cancel_button.clicked.connect(self.reject)
        footer_layout.addWidget(self.cancel_button)

        self.replace_button = QPushButton(_("Replace"), footer)
        self.replace_button.setObjectName("dangerButton")
        self.replace_button.setAutoDefault(False)
        self.replace_button.setAccessibleName(_("Replace existing signed files"))
        self.replace_button.setAccessibleDescription(_("Overwrite the existing signed files"))
        icons.apply_icon(self.replace_button, "trash", tone="error", size=16)
        self.replace_button.clicked.connect(lambda: self._choose(ConflictChoice.REPLACE))
        footer_layout.addWidget(self.replace_button)

        self.save_copy_button = QPushButton(_("Save copy"), footer)
        self.save_copy_button.setObjectName("primaryButton")
        self.save_copy_button.setDefault(True)
        self.save_copy_button.setAutoDefault(True)
        self.save_copy_button.setAccessibleName(_("Save copy"))
        self.save_copy_button.setAccessibleDescription(
            _("Keep existing files and write a new numbered copy")
        )
        icons.apply_icon(self.save_copy_button, "check", tone="on_accent", size=16)
        self.save_copy_button.clicked.connect(lambda: self._choose(ConflictChoice.SAVE_COPY))
        footer_layout.addWidget(self.save_copy_button)
        layout.addWidget(footer)

        self.setTabOrder(self.cancel_button, self.replace_button)
        self.setTabOrder(self.replace_button, self.save_copy_button)

    @property
    def choice(self) -> ConflictChoice:
        """Currently selected conflict decision (defaults to save copy)."""
        return self._choice

    @property
    def apply_to_all(self) -> bool:
        """True when the choice should be applied to every conflicting file."""
        if self._choice is ConflictChoice.CANCEL or len(self.paths) <= 1:
            return False
        return self.apply_to_all_check.isChecked()

    def _choose(self, choice: ConflictChoice) -> None:
        self._choice = choice
        self.accept()

    def reject(self) -> None:
        self._choice = ConflictChoice.CANCEL
        super().reject()

    @staticmethod
    def ask(
        parent: QWidget | None,
        paths: list[Path],
    ) -> tuple[ConflictChoice, bool]:
        """Show the dialog and return ``(choice, apply_to_all)``."""
        dialog = ConflictDialog(parent=parent, paths=paths)
        result = dialog.exec()
        accepted = result == QDialog.DialogCode.Accepted
        choice = dialog.choice if accepted else ConflictChoice.CANCEL
        apply_to_all = dialog.apply_to_all if accepted else False
        dialog.deleteLater()
        return choice, apply_to_all
