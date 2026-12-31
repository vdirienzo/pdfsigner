"""Keyboard shortcuts dialog for PDFSigner."""

from __future__ import annotations

from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QFont, QFontMetrics, QPainter, QPalette, QPen
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QPushButton,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.gui import icons
from pdfsigner.gui.widgets.ui_kit import DialogHeader
from pdfsigner.i18n import _


def shortcut_groups() -> list[tuple[str, list[tuple[str, str]]]]:
    """Return shortcut groups built at call time with current translations.

    The groups mirror the actions wired in MainWindow. The global Delete
    shortcut was removed; the file list is cleared with Ctrl+L only.
    """
    return [
        (
            _("Files"),
            [
                (_("Open PDFs"), "Ctrl+O"),
                (_("Sign PDFs"), "Ctrl+S"),
                (_("Validate signatures"), "Ctrl+Shift+V"),
                (_("Clear file list"), "Ctrl+L"),
                (_("Refresh certificates"), "F5"),
            ],
        ),
        (
            _("Application"),
            [
                (_("Preferences"), "Ctrl+,"),
                (_("Keyboard Shortcuts"), "Ctrl+?"),
                (_("Help"), "F1"),
                (_("Quit"), "Ctrl+Q"),
            ],
        ),
    ]


class ShortcutDelegate(QStyledItemDelegate):
    """Paints group rows as muted labels and shortcuts as keycap chips."""

    ROW_HEIGHT = 32
    H_PADDING = 12
    KEYCAP_GAP = 4

    def _keycap_font(self, base: QFont) -> QFont:
        font = QFont(base)
        font.setPixelSize(11)
        font.setWeight(QFont.Weight.DemiBold)
        return font

    @staticmethod
    def _tokens(sequence: str) -> list[str]:
        if not sequence:
            return []
        parts = [part for part in sequence.split("+") if part]
        return parts or [sequence]

    @staticmethod
    def _chip_width(token: str, metrics: QFontMetrics) -> int:
        return max(metrics.horizontalAdvance(token) + 16, 26)

    def _sequence_width(self, sequence: str, base_font: QFont) -> int:
        if not sequence:
            return 0
        metrics = QFontMetrics(self._keycap_font(base_font))
        tokens = self._tokens(sequence)
        widths = sum(self._chip_width(token, metrics) for token in tokens)
        sep_width = metrics.horizontalAdvance("+") + self.KEYCAP_GAP * 2
        return widths + sep_width * (len(tokens) - 1) + self.H_PADDING * 2

    def sizeHint(self, option: QStyleOptionViewItem, index) -> QSize:  # noqa: N802 - Qt override
        if index.column() == 1:
            if index.parent().isValid():
                text = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
                width = self._sequence_width(text, option.font) + 4
                return QSize(width, self.ROW_HEIGHT)
            return QSize(0, self.ROW_HEIGHT)
        return QSize(40, self.ROW_HEIGHT)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index) -> None:
        painter.save()
        try:
            painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
            palette = option.palette
            rect = option.rect
            is_group = not index.parent().isValid()

            if is_group:
                if index.column() == 0:
                    font = QFont(option.font)
                    font.setPixelSize(11)
                    font.setWeight(QFont.Weight.DemiBold)
                    painter.setFont(font)
                    color = palette.color(QPalette.ColorRole.Text)
                    color.setAlpha(165)
                    painter.setPen(color)
                    text = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
                    text_rect = rect.adjusted(self.H_PADDING, 4, -self.H_PADDING, -2)
                    elided = QFontMetrics(font).elidedText(
                        text,
                        Qt.TextElideMode.ElideRight,
                        text_rect.width(),
                    )
                    painter.drawText(
                        text_rect,
                        Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                        elided,
                    )
                return

            if index.column() == 0:
                font = QFont(option.font)
                font.setPixelSize(13)
                font.setWeight(QFont.Weight.Medium)
                painter.setFont(font)
                painter.setPen(palette.color(QPalette.ColorRole.Text))
                text = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
                text_rect = rect.adjusted(self.H_PADDING + 2, 0, -8, 0)
                elided = QFontMetrics(font).elidedText(
                    text,
                    Qt.TextElideMode.ElideRight,
                    text_rect.width(),
                )
                painter.drawText(
                    text_rect,
                    Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter,
                    elided,
                )
                return

            sequence = str(index.data(Qt.ItemDataRole.DisplayRole) or "")
            tokens = self._tokens(sequence)
            if not tokens:
                return

            font = self._keycap_font(option.font)
            painter.setFont(font)
            metrics = QFontMetrics(font)
            chip_height = metrics.height() + 8
            widths = [self._chip_width(token, metrics) for token in tokens]
            sep_width = self.KEYCAP_GAP * 2 + metrics.horizontalAdvance("+")
            total_width = sum(widths) + sep_width * (len(widths) - 1)
            x = float(rect.right() - self.H_PADDING - total_width)
            top = rect.center().y() - chip_height / 2.0

            background = palette.color(QPalette.ColorRole.AlternateBase)
            border = palette.color(QPalette.ColorRole.Dark)
            text_color = palette.color(QPalette.ColorRole.Text)
            separator_color = palette.color(QPalette.ColorRole.Text)
            separator_color.setAlpha(140)

            for position, (token, width) in enumerate(zip(tokens, widths)):
                chip_rect = QRectF(float(x), float(top), float(width), float(chip_height))
                painter.setPen(QPen(border, 1.0))
                painter.setBrush(background)
                painter.drawRoundedRect(chip_rect, 6.0, 6.0)

                # Subtle keycap depth along the bottom edge.
                painter.setPen(QPen(border, 1.6))
                painter.drawLine(
                    QPointF(chip_rect.left() + 4, chip_rect.bottom() - 1.4),
                    QPointF(chip_rect.right() - 4, chip_rect.bottom() - 1.4),
                )

                painter.setPen(text_color)
                painter.drawText(chip_rect, Qt.AlignmentFlag.AlignCenter, token)
                x += width

                if position < len(widths) - 1:
                    sep_rect = QRectF(float(x), float(top), float(sep_width), float(chip_height))
                    painter.setPen(separator_color)
                    painter.drawText(sep_rect, Qt.AlignmentFlag.AlignCenter, "+")
                    x += sep_width
        finally:
            painter.restore()


class ShortcutsDialog(QDialog):
    """Modal dialog listing the application keyboard shortcuts."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(_("Keyboard Shortcuts"))
        self.setModal(True)
        self.resize(560, 540)
        self.shortcuts = shortcut_groups()
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 14)
        root.setSpacing(12)

        self.header = DialogHeader(
            _("Keyboard shortcuts"),
            _("Work faster with the token and signing actions."),
            self,
        )
        root.addWidget(self.header)

        card = QFrame(self)
        card.setObjectName("cardSurface")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(6, 4, 6, 4)
        card_layout.setSpacing(0)

        self.tree = QTreeWidget(card)
        self.tree.setObjectName("shortcutsTree")
        self.tree.setColumnCount(2)
        self.tree.setHeaderLabels([_("Action"), _("Shortcut")])
        self.tree.setRootIsDecorated(False)
        self.tree.setIndentation(0)
        self.tree.setUniformRowHeights(True)
        self.tree.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.tree.setSelectionMode(QAbstractItemView.SelectionMode.NoSelection)
        self.tree.setAlternatingRowColors(False)
        self.tree.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.tree.setHeaderHidden(True)
        self.tree.setAccessibleName(_("Keyboard shortcuts list"))
        self.tree.setItemDelegate(ShortcutDelegate(self.tree))

        header = self.tree.header()
        header.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)

        for group_name, entries in self.shortcuts:
            group_item = QTreeWidgetItem([group_name, ""])
            group_font = group_item.font(0)
            group_font.setBold(True)
            group_item.setFont(0, group_font)
            group_item.setFlags(Qt.ItemFlag.ItemIsEnabled)
            self.tree.addTopLevelItem(group_item)

            for description, sequence in entries:
                row = QTreeWidgetItem([description, sequence])
                row.setFlags(Qt.ItemFlag.ItemIsEnabled)
                row.setTextAlignment(
                    1,
                    Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter,
                )
                group_item.addChild(row)

            group_item.setExpanded(True)

        card_layout.addWidget(self.tree)
        root.addWidget(card, 1)

        footer = QFrame(self)
        footer.setObjectName("dialogFooter")
        button_row = QHBoxLayout(footer)
        button_row.setContentsMargins(0, 12, 0, 0)
        button_row.setSpacing(8)
        button_row.addStretch(1)
        self.close_button = QPushButton(_("Close"), footer)
        self.close_button.setObjectName("ghostButton")
        self.close_button.setAccessibleName(_("Close"))
        icons.apply_icon(self.close_button, "x", tone="muted", size=16)
        self.close_button.setDefault(True)
        self.close_button.setAutoDefault(True)
        self.close_button.clicked.connect(self.accept)
        button_row.addWidget(self.close_button)
        root.addWidget(footer)


# Compatibility alias for code that used the old GTK window name.
ShortcutsWindow = ShortcutsDialog


def show_shortcuts(parent: QWidget | None = None) -> int:
    """Create and show the keyboard shortcuts dialog modally."""
    dialog = ShortcutsDialog(parent)
    return dialog.exec()
