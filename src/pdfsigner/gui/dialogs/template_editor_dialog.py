"""Template editor dialog for custom signature stamp templates.

PySide6 port of the former GTK template editor. The dialog edits a
:class:`~pdfsigner.core.signature.template.Template` with live preview and
persists it through the core template loader.
"""

from __future__ import annotations

import io
import re
from collections.abc import Callable
from dataclasses import dataclass

from loguru import logger
from PIL import Image
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QColor, QPixmap
from PySide6.QtWidgets import (
    QCheckBox,
    QColorDialog,
    QComboBox,
    QDialog,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QSpinBox,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.core.signature import (
    Layer,
    Template,
    get_builtin_templates_dir,
    render_preview,
    save_user_template,
)
from pdfsigner.gui import icons
from pdfsigner.gui.widgets.ui_kit import DialogHeader
from pdfsigner.i18n import _

TEMPLATE_NAME_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}([0-9A-Fa-f]{2})?$")
_HEX_SHORT_RE = re.compile(r"^#[0-9A-Fa-f]{3}$")

DEFAULT_BACKGROUND_COLOR = "#ffffff"
DEFAULT_BORDER_COLOR = "#333333"
DEFAULT_FIELD_COLOR = "#333333"


@dataclass
class FieldData:
    """Data for one text field in a signature template."""

    text: str
    font_size: int = 10
    color: str = "#333333"
    is_variable: bool = False


# Predefined variables that can be inserted into a text field.
_PREDEFINED_PLACEHOLDERS = frozenset(
    ("{signer_name}", "{org}", "{date}", "{reason}", "{location}")
)


def predefined_fields() -> list[tuple[str, str]]:
    """Return predefined variables as translated ``(label, placeholder)`` pairs."""
    return [
        (_("Signer name"), "{signer_name}"),
        (_("Organization"), "{org}"),
        (_("Date"), "{date}"),
        (_("Reason"), "{reason}"),
        (_("Location"), "{location}"),
    ]


def __getattr__(name: str) -> object:
    """Provide lazy compatibility for the former ``PREDEFINED_FIELDS`` constant."""
    if name == "PREDEFINED_FIELDS":
        return predefined_fields()
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _normalize_color(value: str, default: str) -> str:
    """Normalize a user-entered hex color, raising ValueError when invalid."""
    text = (value or "").strip()
    if not text:
        text = default
    if _HEX_SHORT_RE.match(text):
        text = "#" + "".join(char * 2 for char in text[1:])
    if not _HEX_COLOR_RE.match(text):
        raise ValueError(_("Invalid color '{}': use #rrggbb").format(value))
    return text.lower()


def _calc_text_positions(num_items: int) -> list[float]:
    """Calculate evenly distributed vertical positions for text layers."""
    margin_pct = 10.0
    available_pct = 100.0 - (2.0 * margin_pct)
    if num_items == 1:
        return [margin_pct + available_pct * 0.3]
    spacing = available_pct / (num_items + 0.5)
    return [margin_pct + spacing * (index + 0.5) for index in range(num_items)]


def _pil_to_pixmap(image: Image.Image) -> QPixmap:
    """Convert a PIL image into a QPixmap via PNG bytes."""
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    pixmap = QPixmap()
    pixmap.loadFromData(buffer.getvalue(), "PNG")
    return pixmap


class FieldRow(QFrame):
    """Editable row for one text field in the template editor."""

    changed = Signal()
    delete_requested = Signal()
    move_up_requested = Signal()
    move_down_requested = Signal()

    def __init__(self, field_data: FieldData, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.field_data = field_data
        self._updating = False
        self.setObjectName("templateFieldRow")
        self.setFrameShape(QFrame.Shape.StyledPanel)
        self._setup_ui()
        self._sync_from_data()

    def _setup_ui(self) -> None:
        self.setFrameShape(QFrame.Shape.NoFrame)
        self.setAccessibleName(_("Text field"))

        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 6, 8, 6)
        layout.setSpacing(6)

        self.up_button = QToolButton(self)
        self.up_button.setObjectName("iconButton")
        self.up_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        icons.apply_icon(self.up_button, "chevron-up", tone="muted", size=16)
        self.up_button.setToolTip(_("Move up"))
        self.up_button.setAccessibleName(_("Move field up"))
        self.up_button.setFixedSize(28, 28)
        self.up_button.clicked.connect(self.move_up_requested.emit)

        self.down_button = QToolButton(self)
        self.down_button.setObjectName("iconButton")
        self.down_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        icons.apply_icon(self.down_button, "chevron-down", tone="muted", size=16)
        self.down_button.setToolTip(_("Move down"))
        self.down_button.setAccessibleName(_("Move field down"))
        self.down_button.setFixedSize(28, 28)
        self.down_button.clicked.connect(self.move_down_requested.emit)

        self.text_edit = QLineEdit(self)
        self.text_edit.setPlaceholderText(_("Enter text or insert a variable..."))
        self.text_edit.setAccessibleName(_("Field text"))
        self.text_edit.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.text_edit.textChanged.connect(self._on_text_changed)

        self.predefined_combo = QComboBox(self)
        self.predefined_combo.setObjectName("fieldPredefinedCombo")
        self.predefined_combo.setToolTip(_("Insert a predefined variable"))
        self.predefined_combo.setAccessibleName(_("Predefined variable"))
        self.predefined_combo.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.predefined_combo.setMinimumWidth(150)
        self.predefined_combo.addItem(_("Variable..."), "")
        for label, placeholder in predefined_fields():
            self.predefined_combo.addItem(f"{label} ({placeholder})", placeholder)
        self.predefined_combo.currentIndexChanged.connect(self._on_predefined_activated)

        self.font_size_spin = QSpinBox(self)
        self.font_size_spin.setRange(6, 24)
        self.font_size_spin.setToolTip(_("Font size"))
        self.font_size_spin.setAccessibleName(_("Font size"))
        self.font_size_spin.setFixedWidth(64)
        self.font_size_spin.valueChanged.connect(self._on_font_size_changed)

        self.color_edit = QLineEdit(self)
        self.color_edit.setObjectName("fieldColorEdit")
        self.color_edit.setMaxLength(9)
        self.color_edit.setFixedWidth(86)
        self.color_edit.setToolTip(_("Text color (#rrggbb)"))
        self.color_edit.setAccessibleName(_("Text color (hex)"))
        self.color_edit.textChanged.connect(self._on_color_changed)

        self.color_button = QToolButton(self)
        self.color_button.setObjectName("iconButton")
        self.color_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        icons.apply_icon(self.color_button, "pen", tone="ink", size=16)
        self.color_button.setToolTip(_("Choose color"))
        self.color_button.setAccessibleName(_("Choose text color"))
        self.color_button.setFixedSize(28, 28)
        self.color_button.clicked.connect(self._choose_color)

        self.delete_button = QToolButton(self)
        self.delete_button.setObjectName("iconButton")
        self.delete_button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        icons.apply_icon(self.delete_button, "trash", tone="error", size=16)
        self.delete_button.setToolTip(_("Remove field"))
        self.delete_button.setAccessibleName(_("Remove field"))
        self.delete_button.setFixedSize(28, 28)
        self.delete_button.clicked.connect(self.delete_requested.emit)

        primary_row = QHBoxLayout()
        primary_row.setContentsMargins(0, 0, 0, 0)
        primary_row.setSpacing(4)
        primary_row.addWidget(self.up_button)
        primary_row.addWidget(self.down_button)
        primary_row.addWidget(self.text_edit, 1)
        primary_row.addWidget(self.delete_button)
        layout.addLayout(primary_row)

        secondary_row = QHBoxLayout()
        secondary_row.setContentsMargins(0, 0, 0, 0)
        secondary_row.setSpacing(6)
        secondary_row.addWidget(self.predefined_combo, 1)
        secondary_row.addWidget(self.font_size_spin)
        secondary_row.addWidget(self.color_edit)
        secondary_row.addWidget(self.color_button)
        layout.addLayout(secondary_row)

    def _sync_from_data(self) -> None:
        self._updating = True
        try:
            self.text_edit.setText(self.field_data.text)
            self.font_size_spin.setValue(int(self.field_data.font_size))
            self.color_edit.setText(self.field_data.color)
        finally:
            self._updating = False

    def _on_text_changed(self, text: str) -> None:
        if self._updating:
            return
        self.field_data.text = text
        self.field_data.is_variable = text.strip() in _PREDEFINED_PLACEHOLDERS
        self.changed.emit()

    def _on_font_size_changed(self, value: int) -> None:
        if self._updating:
            return
        self.field_data.font_size = int(value)
        self.changed.emit()

    def _on_color_changed(self, text: str) -> None:
        if self._updating:
            return
        self.field_data.color = text
        self.changed.emit()

    def _on_predefined_activated(self, index: int) -> None:
        placeholder = self.predefined_combo.itemData(index)
        if not placeholder:
            return
        current = self.text_edit.text()
        if not current.strip() or current.strip() in _PREDEFINED_PLACEHOLDERS:
            self.text_edit.setText(placeholder)
        else:
            self.text_edit.insert(placeholder)

    def _choose_color(self) -> None:
        initial = QColor(self.color_edit.text().strip())
        if not initial.isValid():
            initial = QColor("#000000")
        color = QColorDialog.getColor(initial, self, _("Choose Text Color"))
        if color.isValid():
            self.color_edit.setText(color.name())

    def get_field_data(self) -> FieldData:
        """Return the current field values."""
        return FieldData(
            text=self.text_edit.text(),
            font_size=int(self.font_size_spin.value()),
            color=self.color_edit.text(),
            is_variable=self.text_edit.text().strip() in _PREDEFINED_PLACEHOLDERS,
        )

    @property
    def text(self) -> str:
        return self.text_edit.text()

    @property
    def font_size(self) -> int:
        return int(self.font_size_spin.value())

    @property
    def color(self) -> str:
        return self.color_edit.text()

    @property
    def is_variable(self) -> bool:
        return self.text_edit.text().strip() in _PREDEFINED_PLACEHOLDERS

    def update_move_buttons(self, can_move_up: bool, can_move_down: bool) -> None:
        """Enable or disable the reorder buttons for this row."""
        self.up_button.setEnabled(can_move_up)
        self.down_button.setEnabled(can_move_down)


class TemplateEditorDialog(QDialog):
    """Dialog for creating or editing a custom signature template."""

    PREVIEW_DEBOUNCE_MS = 250

    def __init__(
        self,
        parent: QWidget | None = None,
        edit_template: Template | None = None,
        on_template_saved: Callable[[str], None] | None = None,
    ) -> None:
        super().__init__(parent)
        self._edit_template = edit_template
        self._edit_mode = edit_template is not None
        self._on_template_saved = on_template_saved
        self._loading = True

        self.fields: list[FieldRow] = []
        self.saved_template_name: str | None = None
        self._preview_ok = False

        self.setModal(True)
        self.resize(580, 720)
        self.setMinimumSize(520, 600)
        self.setWindowTitle(_("Edit Template") if self._edit_mode else _("Create Custom Template"))
        self.setAccessibleName(self.windowTitle())
        self.setAccessibleDescription(
            _("Define text lines, colors and optional QR code for the signature stamp.")
        )

        self._preview_timer = QTimer(self)
        self._preview_timer.setSingleShot(True)
        self._preview_timer.setInterval(self.PREVIEW_DEBOUNCE_MS)
        self._preview_timer.timeout.connect(self._update_preview)

        self._setup_ui()

        if self._edit_mode and edit_template is not None:
            self._load_template(edit_template)
        else:
            self._add_default_fields()

        self._loading = False
        self._update_qr_controls()
        self._update_move_buttons()
        self._update_preview()

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------
    def _setup_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(18, 14, 18, 12)
        root.setSpacing(10)

        title_text = _("Edit Template") if self._edit_mode else _("Create Custom Template")
        self.header = DialogHeader(
            title_text,
            _("Define text lines, colors and optional QR code for the signature stamp."),
            self,
        )
        self.header.setAccessibleName(title_text)
        root.addWidget(self.header)

        self.preview_group = self._build_preview_group()
        root.addWidget(self.preview_group)

        self.form_scroll = QScrollArea(self)
        self.form_scroll.setWidgetResizable(True)
        self.form_scroll.setFrameShape(QFrame.Shape.NoFrame)
        self.form_scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.form_scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.form_scroll.setAccessibleName(_("Template form"))

        form_host = QWidget(self.form_scroll)
        form_layout = QVBoxLayout(form_host)
        form_layout.setContentsMargins(0, 0, 8, 0)
        form_layout.setSpacing(12)

        form_layout.addWidget(self._build_basic_group())
        form_layout.addWidget(self._build_dimensions_group())
        form_layout.addWidget(self._build_appearance_group())
        form_layout.addWidget(self._build_fields_group())
        form_layout.addWidget(self._build_qr_group())

        self.form_scroll.setWidget(form_host)
        root.addWidget(self.form_scroll, 1)

        self.footer = QFrame(self)
        self.footer.setObjectName("dialogFooter")
        footer_layout = QVBoxLayout(self.footer)
        footer_layout.setContentsMargins(0, 10, 0, 0)
        footer_layout.setSpacing(8)

        self.error_label = QLabel("", self.footer)
        self.error_label.setObjectName("errorText")
        self.error_label.setWordWrap(True)
        self.error_label.setVisible(False)
        self.error_label.setAccessibleName(_("Error"))
        footer_layout.addWidget(self.error_label)

        buttons = QHBoxLayout()
        buttons.setContentsMargins(0, 0, 0, 0)
        buttons.setSpacing(8)
        buttons.addStretch(1)

        self.cancel_button = QPushButton(_("Cancel"), self.footer)
        self.cancel_button.setObjectName("ghostButton")
        self.cancel_button.setAutoDefault(False)
        self.cancel_button.setAccessibleDescription(_("Discard changes and close"))
        icons.apply_icon(self.cancel_button, "x", tone="muted", size=16)
        self.cancel_button.clicked.connect(self.reject)
        buttons.addWidget(self.cancel_button)

        self.save_button = QPushButton(_("Save") if self._edit_mode else _("Create"), self.footer)
        self.save_button.setObjectName("primaryButton")
        self.save_button.setDefault(True)
        self.save_button.setAccessibleDescription(
            _("Save template changes") if self._edit_mode else _("Create and save template")
        )
        icons.apply_icon(self.save_button, "check", tone="on_accent", size=16)
        self.save_button.clicked.connect(self.save)
        buttons.addWidget(self.save_button)
        footer_layout.addLayout(buttons)

        root.addWidget(self.footer)
        self._apply_tab_order()

    def _apply_tab_order(self) -> None:
        widgets: list[QWidget] = [
            self.name_edit,
            self.description_edit,
            self.width_spin,
            self.height_spin,
            self.bg_color_edit,
            self.bg_color_button,
            self.border_check,
            self.border_color_edit,
            self.border_color_button,
            self.add_field_button,
        ]
        for row in self.fields:
            widgets.extend(
                [
                    row.up_button,
                    row.down_button,
                    row.text_edit,
                    row.predefined_combo,
                    row.font_size_spin,
                    row.color_edit,
                    row.color_button,
                    row.delete_button,
                ]
            )
        widgets.extend(
            [
                self.qr_check,
                self.qr_position_combo,
                self.cancel_button,
                self.save_button,
            ]
        )
        for previous, current in zip(widgets, widgets[1:], strict=False):
            self.setTabOrder(previous, current)

    def _group(self, title: str, object_name: str) -> tuple[QGroupBox, QVBoxLayout]:
        group = QGroupBox(title, self)
        group.setObjectName(object_name)
        group.setAccessibleName(title)
        layout = QVBoxLayout(group)
        # QSS padding on QGroupBox already reserves room for the title.
        layout.setContentsMargins(4, 0, 4, 4)
        layout.setSpacing(8)
        return group, layout

    @staticmethod
    def _field_label(text: str, buddy: QWidget) -> QLabel:
        caption = QLabel(text)
        caption.setObjectName("caption")
        caption.setBuddy(buddy)
        caption.setMinimumWidth(110)
        return caption

    @classmethod
    def _labeled_row(cls, label: str, widget: QWidget) -> QWidget:
        container = QWidget()
        row = QHBoxLayout(container)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(10)
        caption = cls._field_label(label, widget)
        row.addWidget(caption)
        row.addWidget(widget, 1)
        return container

    def _build_basic_group(self) -> QGroupBox:
        group, layout = self._group(_("Basic Info"), "templateBasicGroup")

        self.name_edit = QLineEdit("my_template", group)
        self.name_edit.setObjectName("templateNameEdit")
        self.name_edit.setAccessibleName(_("Template name"))
        self.name_edit.setAccessibleDescription(_("File name for the custom template"))
        self.name_edit.textChanged.connect(self._on_form_changed)
        layout.addWidget(self._labeled_row(_("Name"), self.name_edit))

        self.description_edit = QLineEdit(_("Custom signature template"), group)
        self.description_edit.setObjectName("templateDescriptionEdit")
        self.description_edit.setAccessibleName(_("Template description"))
        self.description_edit.textChanged.connect(self._on_form_changed)
        layout.addWidget(self._labeled_row(_("Description"), self.description_edit))
        return group

    def _build_dimensions_group(self) -> QGroupBox:
        group, layout = self._group(_("Dimensions"), "templateDimensionsGroup")
        dimensions = QWidget(group)
        row = QHBoxLayout(dimensions)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(10)

        self.width_spin = QSpinBox(dimensions)
        self.width_spin.setObjectName("templateWidthSpin")
        self.width_spin.setAccessibleName(_("Width (mm)"))
        self.width_spin.setRange(10, 200)
        self.width_spin.setValue(60)
        self.width_spin.valueChanged.connect(self._on_form_changed)
        width_label = self._field_label(_("Width (mm)"), self.width_spin)
        row.addWidget(width_label)
        row.addWidget(self.width_spin, 1)

        self.height_spin = QSpinBox(dimensions)
        self.height_spin.setObjectName("templateHeightSpin")
        self.height_spin.setAccessibleName(_("Height (mm)"))
        self.height_spin.setRange(5, 100)
        self.height_spin.setValue(25)
        self.height_spin.valueChanged.connect(self._on_form_changed)
        height_label = self._field_label(_("Height (mm)"), self.height_spin)
        row.addWidget(height_label)
        row.addWidget(self.height_spin, 1)
        layout.addWidget(dimensions)
        return group

    def _build_color_row(
        self, label: str, edit: QLineEdit, object_name: str, dialog_title: str
    ) -> tuple[QWidget, QToolButton]:
        container = QWidget()
        row = QHBoxLayout(container)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(6)
        edit.setObjectName(object_name)
        edit.setAccessibleName(label)
        edit.setMaxLength(9)
        edit.setFixedWidth(100)
        row.addWidget(edit)

        button = QToolButton(container)
        button.setObjectName("iconButton")
        button.setToolButtonStyle(Qt.ToolButtonStyle.ToolButtonIconOnly)
        icons.apply_icon(button, "pen", tone="ink", size=16)
        button.setToolTip(_("Choose color"))
        button.setAccessibleName(dialog_title)
        button.setFixedSize(28, 28)

        def choose() -> None:
            initial = QColor(edit.text().strip())
            if not initial.isValid():
                initial = QColor("#ffffff")
            color = QColorDialog.getColor(initial, self, dialog_title)
            if color.isValid():
                edit.setText(color.name())

        button.clicked.connect(choose)
        row.addWidget(button)
        row.addStretch(1)
        layout_container = QWidget()
        outer = QHBoxLayout(layout_container)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(10)
        caption = self._field_label(label, edit)
        outer.addWidget(caption)
        outer.addWidget(container, 1)
        return layout_container, button

    def _build_appearance_group(self) -> QGroupBox:
        group, layout = self._group(_("Appearance"), "templateAppearanceGroup")

        self.bg_color_edit = QLineEdit(DEFAULT_BACKGROUND_COLOR, group)
        self.bg_color_edit.textChanged.connect(self._on_form_changed)
        bg_row, self.bg_color_button = self._build_color_row(
            _("Background color"), self.bg_color_edit, "bgColorEdit", _("Choose Background")
        )
        layout.addWidget(bg_row)

        self.border_check = QCheckBox(_("Show border"), group)
        self.border_check.setObjectName("templateBorderCheck")
        self.border_check.setChecked(True)
        self.border_check.toggled.connect(self._on_form_changed)
        layout.addWidget(self.border_check)

        self.border_color_edit = QLineEdit(DEFAULT_BORDER_COLOR, group)
        self.border_color_edit.textChanged.connect(self._on_form_changed)
        border_row, self.border_color_button = self._build_color_row(
            _("Border color"),
            self.border_color_edit,
            "borderColorEdit",
            _("Choose Border Color"),
        )
        layout.addWidget(border_row)
        return group

    def _build_fields_group(self) -> QGroupBox:
        group, layout = self._group(_("Text Fields"), "templateFieldsGroup")
        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(8)
        hint = QLabel(_("Add, remove and reorder text fields"), group)
        hint.setObjectName("caption")
        hint.setWordWrap(True)
        header_row.addWidget(hint, 1)
        self.add_field_button = QPushButton(_("Add field"), group)
        self.add_field_button.setObjectName("ghostButton")
        self.add_field_button.setAutoDefault(False)
        self.add_field_button.setToolTip(_("Add a new text field"))
        self.add_field_button.setAccessibleDescription(_("Add a new text field"))
        icons.apply_icon(self.add_field_button, "plus", tone="ink", size=16)
        self.add_field_button.clicked.connect(lambda: self.add_field())
        header_row.addWidget(self.add_field_button)
        layout.addLayout(header_row)

        self.fields_container = QWidget(group)
        self.fields_container.setAccessibleName(_("Text fields"))
        self._fields_layout = QVBoxLayout(self.fields_container)
        self._fields_layout.setContentsMargins(0, 0, 0, 0)
        self._fields_layout.setSpacing(6)
        layout.addWidget(self.fields_container)
        return group

    def _build_qr_group(self) -> QGroupBox:
        group, layout = self._group(_("QR Code"), "templateQrGroup")

        self.qr_check = QCheckBox(_("Include QR code"), group)
        self.qr_check.setObjectName("templateQrCheck")
        self.qr_check.toggled.connect(self._on_qr_toggled)
        layout.addWidget(self.qr_check)

        qr_row = QWidget(group)
        row = QHBoxLayout(qr_row)
        row.setContentsMargins(0, 0, 0, 0)
        row.setSpacing(10)
        self.qr_position_combo = QComboBox(qr_row)
        self.qr_position_combo.setObjectName("templateQrPositionCombo")
        self.qr_position_combo.setAccessibleName(_("QR position"))
        self.qr_position_combo.addItem(_("Left side"), "left")
        self.qr_position_combo.addItem(_("Right side"), "right")
        self.qr_position_combo.currentIndexChanged.connect(self._on_form_changed)
        label = self._field_label(_("QR position"), self.qr_position_combo)
        row.addWidget(label)
        row.addWidget(self.qr_position_combo, 1)
        layout.addWidget(qr_row)
        return group

    def _build_preview_group(self) -> QGroupBox:
        group, layout = self._group(_("Preview"), "previewGroup")
        group.setAccessibleName(_("Signature stamp preview"))
        self.preview_label = QLabel(_("Loading preview..."), group)
        self.preview_label.setObjectName("templatePreviewLabel")
        self.preview_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.preview_label.setWordWrap(True)
        self.preview_label.setFixedHeight(132)
        self.preview_label.setAccessibleName(_("Template preview"))
        self.preview_label.setAccessibleDescription(_("Live preview of the signature stamp"))
        self.preview_label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        layout.addWidget(self.preview_label)
        return group

    # ------------------------------------------------------------------
    # Field management
    # ------------------------------------------------------------------
    def _add_default_fields(self) -> None:
        self.add_field(
            FieldData(text="{signer_name}", font_size=11, color="#000000", is_variable=True)
        )
        self.add_field(FieldData(text="{date}", font_size=8, color="#888888", is_variable=True))

    def add_field(self, field_data: FieldData | None = None) -> FieldRow:
        """Add a text field row and return it."""
        data = field_data or FieldData(
            text="", font_size=10, color=DEFAULT_FIELD_COLOR, is_variable=False
        )
        row = FieldRow(data, self.fields_container)
        row.changed.connect(self._on_form_changed)
        row.delete_requested.connect(lambda row=row: self.remove_field(row))
        row.move_up_requested.connect(lambda row=row: self.move_field_up(row))
        row.move_down_requested.connect(lambda row=row: self.move_field_down(row))
        self.fields.append(row)
        self._fields_layout.addWidget(row)
        self._update_move_buttons()
        self._apply_tab_order()
        self._on_form_changed()
        return row

    def remove_field(self, row: FieldRow) -> None:
        """Remove a field row from the editor."""
        if row not in self.fields:
            return
        self.fields.remove(row)
        self._fields_layout.removeWidget(row)
        row.setParent(None)
        row.deleteLater()
        self._update_move_buttons()
        self._apply_tab_order()
        self._on_form_changed()

    def move_field_up(self, row: FieldRow) -> None:
        """Move a field row one position up."""
        if row not in self.fields:
            return
        index = self.fields.index(row)
        if index > 0:
            self.fields[index], self.fields[index - 1] = (
                self.fields[index - 1],
                self.fields[index],
            )
            self._rebuild_fields_layout()

    def move_field_down(self, row: FieldRow) -> None:
        """Move a field row one position down."""
        if row not in self.fields:
            return
        index = self.fields.index(row)
        if index < len(self.fields) - 1:
            self.fields[index], self.fields[index + 1] = (
                self.fields[index + 1],
                self.fields[index],
            )
            self._rebuild_fields_layout()

    def _rebuild_fields_layout(self) -> None:
        while self._fields_layout.count():
            self._fields_layout.takeAt(0)
        for row in self.fields:
            self._fields_layout.addWidget(row)
        self._update_move_buttons()
        self._apply_tab_order()
        self._on_form_changed()

    def _update_move_buttons(self) -> None:
        count = len(self.fields)
        for index, row in enumerate(self.fields):
            row.update_move_buttons(can_move_up=index > 0, can_move_down=index < count - 1)

    # ------------------------------------------------------------------
    # Template form values
    # ------------------------------------------------------------------
    def _load_template(self, template: Template) -> None:
        self.name_edit.setText(template.name)
        self.name_edit.setEnabled(False)
        self.name_edit.setToolTip(_("Template name cannot be changed in edit mode"))
        self.description_edit.setText(template.description or "")
        self.width_spin.setValue(int(round(template.width_mm)))
        self.height_spin.setValue(int(round(template.height_mm)))

        self.bg_color_edit.setText(DEFAULT_BACKGROUND_COLOR)
        self.border_check.setChecked(False)
        self.border_color_edit.setText(DEFAULT_BORDER_COLOR)
        self.qr_check.setChecked(False)
        self.qr_position_combo.setCurrentIndex(0)

        for layer in template.layers:
            if layer.type == "background" and layer.color:
                self.bg_color_edit.setText(layer.color)
            elif layer.type == "border":
                self.border_check.setChecked(True)
                if layer.color:
                    self.border_color_edit.setText(layer.color)
            elif layer.type == "text":
                text = layer.text or ""
                self.add_field(
                    FieldData(
                        text=text,
                        font_size=int(layer.font_size or 10),
                        color=layer.color or "#000000",
                        is_variable=text.strip() in _PREDEFINED_PLACEHOLDERS,
                    )
                )
            elif layer.type == "qr":
                self.qr_check.setChecked(True)
                if layer.x is not None and layer.x > 50:
                    self.qr_position_combo.setCurrentIndex(self.qr_position_combo.findData("right"))
                else:
                    self.qr_position_combo.setCurrentIndex(self.qr_position_combo.findData("left"))

    def build_template(self) -> Template:
        """Build a Template object from the current form values."""
        layers: list[Layer] = []
        has_qr = self.qr_check.isChecked()
        qr_position = self.qr_position_combo.currentData() or "left"

        background_color = _normalize_color(self.bg_color_edit.text(), DEFAULT_BACKGROUND_COLOR)
        layers.append(Layer(type="background", color=background_color))

        if self.border_check.isChecked():
            border_color = _normalize_color(self.border_color_edit.text(), DEFAULT_BORDER_COLOR)
            layers.append(Layer(type="border", color=border_color, border_width=1))

        if has_qr:
            qr_x = 3 if qr_position == "left" else 72
            layers.append(Layer(type="qr", x=qr_x, y=10, width=25, height=80))

        if has_qr and qr_position == "left":
            text_x = 32.0
        else:
            text_x = 5.0

        text_items: list[tuple[FieldData, str]] = []
        for row in self.fields:
            data = row.get_field_data()
            if data.is_variable or data.text.strip():
                if not data.text.strip():
                    continue
                color = _normalize_color(data.color, "#000000")
                text_items.append((data, color))

        if text_items:
            positions = _calc_text_positions(len(text_items))
            for (data, color), y in zip(text_items, positions, strict=True):
                layers.append(
                    Layer(
                        type="text",
                        x=text_x,
                        y=y,
                        text=data.text,
                        font_size=int(data.font_size),
                        color=color,
                    )
                )

        return Template(
            name=self.name_edit.text().strip(),
            description=self.description_edit.text().strip(),
            width_mm=float(self.width_spin.value()),
            height_mm=float(self.height_spin.value()),
            layers=layers,
        )

    # Backwards-friendly alias for tests and callers.
    _build_template = build_template

    # ------------------------------------------------------------------
    # Signals / preview
    # ------------------------------------------------------------------
    def _on_form_changed(self, *_args: object) -> None:
        if self._loading:
            return
        self._schedule_preview()

    def _on_qr_toggled(self, checked: bool) -> None:
        self._update_qr_controls()
        if self._loading:
            return
        if checked and self.width_spin.value() < 70:
            self.width_spin.setValue(70)
        self._on_form_changed()

    def _update_qr_controls(self) -> None:
        self.qr_position_combo.setEnabled(self.qr_check.isChecked())

    def _schedule_preview(self) -> None:
        if not hasattr(self, "_preview_timer"):
            return
        self._preview_timer.start()

    def _update_preview(self) -> None:
        """Render the current form state into the preview label."""
        if self._loading or not hasattr(self, "preview_label"):
            return
        try:
            template = self.build_template()
            errors = template.validate()
            if errors:
                self._set_preview_placeholder(errors[0])
                return
            image = render_preview(
                template,
                width_px=300,
                templates_dir=get_builtin_templates_dir(),
            )
            pixmap = _pil_to_pixmap(image)
            if pixmap.isNull():
                raise ValueError("Rendered preview is empty")
            scaled = pixmap.scaled(
                320,
                104,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            self.preview_label.setPixmap(scaled)
            self.preview_label.setText("")
            self.preview_label.setToolTip("")
            self.preview_label.setAccessibleDescription(_("Live preview of the signature stamp"))
            self._preview_ok = True
        except Exception as exc:
            logger.debug(f"Template preview update failed: {exc}")
            self._set_preview_placeholder(str(exc))

    def _set_preview_placeholder(self, message: str) -> None:
        self._preview_ok = False
        self.preview_label.clear()
        self.preview_label.setText(message or _("Preview unavailable"))
        self.preview_label.setWordWrap(True)
        self.preview_label.setToolTip(message)
        self.preview_label.setAccessibleDescription(message or _("Preview unavailable"))

    # ------------------------------------------------------------------
    # Saving
    # ------------------------------------------------------------------
    def _show_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setVisible(True)

    def _clear_error(self) -> None:
        self.error_label.setText("")
        self.error_label.setVisible(False)

    def save(self) -> bool:
        """Validate and save the template. Returns True on success."""
        self._clear_error()
        try:
            template = self.build_template()
        except ValueError as exc:
            self._show_error(str(exc))
            return False

        errors = template.validate()
        if errors:
            self._show_error(errors[0])
            return False

        name = template.name
        if not name:
            self._show_error(_("Template name is required"))
            return False
        if len(name) > 64 or not TEMPLATE_NAME_RE.match(name):
            self._show_error(
                _("Name must contain only letters, numbers, underscores or hyphens (max 64)")
            )
            return False

        try:
            save_user_template(template)
        except Exception as exc:
            logger.error(f"Failed to save template: {exc}")
            self._show_error(_("Failed to save template: {}").format(exc))
            return False

        logger.info(f"Saved template: {name}")
        self.saved_template_name = name
        if self._on_template_saved is not None:
            try:
                self._on_template_saved(name)
            except Exception as exc:  # pragma: no cover - callback must not break save
                logger.error(f"Template saved callback failed: {exc}")
        self.accept()
        return True
