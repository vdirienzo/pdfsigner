"""Qt dialog for configuring signature stamp, position and metadata."""

from __future__ import annotations

import io
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any

from loguru import logger
from PIL import Image
from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent, QPixmap
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.config.settings import get_settings
from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signature import get_builtin_templates_dir, load_template, render_preview
from pdfsigner.core.signer.appearance_defaults import appearance_from_settings
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.signer.signature_fields import SignatureFieldInfo, list_signature_fields
from pdfsigner.gui import icons
from pdfsigner.gui.dialogs.position_preview_dialog import (
    PositionPreviewDialog,
    overlay_preview_qr_placeholder,
)
from pdfsigner.gui.models import normalize_pdf_passwords, normalize_pdf_path
from pdfsigner.gui.signature_options import (
    CUSTOM_POSITION_ID,
    NEW_FIELD_VALUE,
    TEXT_STAMP_VALUE,
    SignatureOptionsResult,
    build_signature_appearance,
    format_pades_expectation,
    format_signature_field_info,
    get_page_choices,
    get_position_choices,
    get_template_choices,
    intersect_signature_fields,
    predict_and_format_pades_expectation,
    resolve_template_dimensions,
)
from pdfsigner.gui.widgets.signature_preview_panel import SignaturePreviewPanel
from pdfsigner.gui.widgets.ui_kit import DialogHeader
from pdfsigner.i18n import _


def _pil_to_pixmap(image: Image.Image) -> QPixmap:
    """Convert a PIL image into a QPixmap via PNG bytes."""
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    pixmap = QPixmap()
    pixmap.loadFromData(buffer.getvalue(), "PNG")
    return pixmap


class SignatureOptionsDialog(QDialog):
    """Dialog to configure signature template, position and metadata before signing."""

    def __init__(
        self,
        parent: QWidget | None = None,
        default_appearance: SignatureAppearance | None = None,
        preview_files: list[Path] | None = None,
        settings: Any = None,
        pdf_passwords: Mapping[Path, str] | None = None,
        certificate: Any = None,
        cert_chain_complete: bool | None = None,
    ) -> None:
        super().__init__(parent)
        self.setWindowTitle(_("Signature Options"))
        self.setModal(True)

        settings_obj = settings if settings is not None else get_settings()
        self._settings = settings_obj
        if cert_chain_complete is None and certificate is not None:
            raw_chain_complete = getattr(certificate, "cert_chain_complete", None)
            if raw_chain_complete is None or isinstance(raw_chain_complete, bool):
                cert_chain_complete = raw_chain_complete
        self._cert_chain_complete = cert_chain_complete
        self.pades_expectation, self.pades_expectation_text = predict_and_format_pades_expectation(
            settings_obj,
            cert_chain_complete=cert_chain_complete,
            include_reasons=False,
        )
        self.pades_expectation_details = format_pades_expectation(
            self.pades_expectation,
            include_reasons=True,
        )
        self._explicit_default_appearance = default_appearance is not None
        resolved_default = (
            default_appearance
            if default_appearance is not None
            else appearance_from_settings(settings_obj)
        )
        self.default_appearance = resolved_default
        self._text_default_appearance = self._build_text_default_appearance(
            resolved_default,
            settings_obj,
        )
        self.preview_files: list[Path] = list(preview_files) if preview_files else []
        self._pdf_passwords: dict[Path, str] = normalize_pdf_passwords(pdf_passwords)

        if self._first_preview_path() is not None:
            self.resize(880, 700)
            self.setMinimumSize(760, 660)
        else:
            self.resize(820, 620)
            self.setMinimumSize(680, 580)

        self._updating_position = False
        self._preview_dialog: PositionPreviewDialog | None = None
        self._preview_restore_position_id: str | None = None
        self._custom_position: CustomPosition | None = None
        self._signature_fields: list[SignatureFieldInfo] = []
        self._fields_by_name: dict[str, SignatureFieldInfo] = {}
        self._last_valid_field_index = 0

        default_preference = self.default_appearance.position_preference
        if (
            isinstance(default_preference, PositionPreference)
            and default_preference is PositionPreference.CUSTOM
        ):
            default_custom = getattr(self.default_appearance, "custom_position", None)
            if isinstance(default_custom, CustomPosition):
                self._custom_position = default_custom
            self._previous_position_id = PositionPreference.AUTO.value
        else:
            self._previous_position_id = (
                default_preference.value
                if isinstance(default_preference, PositionPreference)
                else PositionPreference.AUTO.value
            )

        self._initial_template_choice = self._initial_template_choice_for(resolved_default)
        self._template_choices = get_template_choices()

        self._build_ui(settings_obj)
        self._load_signature_fields()
        self._connect_signals()
        self._update_position_options_visibility()
        self._refresh_live_preview()
        passwords_ref = self._pdf_passwords
        self.destroyed.connect(lambda *_args, p=passwords_ref: p.clear())

    def _build_text_default_appearance(
        self,
        resolved_default: SignatureAppearance,
        settings_obj: Any,
    ) -> SignatureAppearance:
        """Return raw text-stamp defaults used when no template is selected."""
        template = getattr(resolved_default, "template", "") or ""
        if not self._explicit_default_appearance:
            return appearance_from_settings(settings_obj, template="")
        if not template:
            return resolved_default
        raw = appearance_from_settings(settings_obj, template="")
        return replace(
            raw,
            visible=resolved_default.visible,
            page=resolved_default.page,
            position_preference=resolved_default.position_preference,
            custom_position=resolved_default.custom_position,
            show_date=resolved_default.show_date,
            show_name=resolved_default.show_name,
            qr_position=resolved_default.qr_position,
            replace_field_appearance=resolved_default.replace_field_appearance,
        )

    @staticmethod
    def _initial_template_choice_for(appearance: SignatureAppearance) -> str:
        if not appearance.visible:
            return ""
        template = getattr(appearance, "template", "") or ""
        return template or TEXT_STAMP_VALUE

    @property
    def pdf_passwords(self) -> dict[Path, str]:
        """Copy of the in-memory PDF passwords used for preview and fields."""
        return normalize_pdf_passwords(self._pdf_passwords)

    def _clear_pdf_secrets(self) -> None:
        self._pdf_passwords.clear()
        preview_panel = getattr(self, "preview_panel", None)
        if preview_panel is not None:
            try:
                preview_panel.clear_pdf_passwords()
            except RuntimeError:
                # The child widget may already be deleted during teardown.
                pass

    def done(self, result: int) -> None:
        """Close the dialog and forget in-memory PDF passwords."""
        self._clear_pdf_secrets()
        super().done(result)

    def accept(self) -> None:
        """Accept the dialog and forget in-memory PDF passwords."""
        self._clear_pdf_secrets()
        super().accept()

    def reject(self) -> None:
        """Reject the dialog and forget in-memory PDF passwords."""
        self._clear_pdf_secrets()
        super().reject()

    def closeEvent(self, event: QCloseEvent) -> None:  # noqa: N802 - Qt override
        self._clear_pdf_secrets()
        super().closeEvent(event)

    # -- UI construction -------------------------------------------------

    def _build_ui(self, settings: Any) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(22, 20, 22, 16)
        layout.setSpacing(14)

        self.header = DialogHeader(
            _("Signature options"),
            _("Choose the stamp, placement and metadata for this batch."),
            self,
        )
        layout.addWidget(self.header)

        columns = QHBoxLayout()
        columns.setContentsMargins(0, 0, 0, 0)
        columns.setSpacing(14)

        left_column = QWidget(self)
        left_layout = QVBoxLayout(left_column)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(8)

        form_card = QFrame(left_column)
        form_card.setObjectName("card")
        form_layout = QVBoxLayout(form_card)
        form_layout.setContentsMargins(16, 12, 16, 12)
        form_layout.setSpacing(8)

        self.placement_title = QLabel(_("Stamp and placement"), form_card)
        self.placement_title.setObjectName("sectionTitle")
        form_layout.addWidget(self.placement_title)

        grid = QGridLayout()
        grid.setHorizontalSpacing(12)
        grid.setVerticalSpacing(6)
        grid.setColumnStretch(1, 1)
        form_layout.addLayout(grid)

        self.field_combo = QComboBox(self)
        self.field_combo.addItem(_("New signature field (automatic)"), NEW_FIELD_VALUE)
        self.field_combo.setAccessibleName(_("Signature field"))
        self.field_combo.setAccessibleDescription(
            _("Choose an existing signature field or create a new field automatically")
        )
        self.field_combo.setToolTip(
            _("Select an existing signature field to fill it in place instead of creating one.")
        )

        self.field_label = QLabel(_("Signature field"), self)
        self.field_label.setObjectName("fieldLabel")
        self.field_label.setBuddy(self.field_combo)
        grid.addWidget(self.field_label, 0, 0)
        grid.addWidget(self.field_combo, 0, 1, 1, 2)

        self.template_combo = QComboBox(self)
        for value, label in self._template_choices:
            self.template_combo.addItem(label, value)
        template_index = self.template_combo.findData(self._initial_template_choice)
        if template_index < 0 and self._initial_template_choice not in ("", TEXT_STAMP_VALUE):
            self.template_combo.addItem(
                self._initial_template_choice,
                self._initial_template_choice,
            )
            template_index = self.template_combo.count() - 1
        if template_index < 0:
            template_index = self.template_combo.findData(TEXT_STAMP_VALUE)
        self.template_combo.setCurrentIndex(template_index if template_index >= 0 else 0)
        self.template_combo.setAccessibleName(_("Stamp template"))
        self.template_combo.setAccessibleDescription(_("Select the visual stamp template"))

        self.template_label = QLabel(_("Stamp"), self)
        self.template_label.setObjectName("fieldLabel")
        self.template_label.setBuddy(self.template_combo)
        grid.addWidget(self.template_label, 1, 0)
        grid.addWidget(self.template_combo, 1, 1, 1, 2)

        self.page_combo = QComboBox(self)
        for value, label in get_page_choices():
            self.page_combo.addItem(label, value)
        self.page_combo.setAccessibleName(_("Page selection"))
        self.page_combo.setAccessibleDescription(_("Select which pages to sign"))

        self.page_label = QLabel(_("Page"), self)
        self.page_label.setObjectName("fieldLabel")
        self.page_label.setBuddy(self.page_combo)
        grid.addWidget(self.page_label, 2, 0)
        grid.addWidget(self.page_combo, 2, 1, 1, 2)

        self.custom_page_entry = QLineEdit(self)
        self.custom_page_entry.setPlaceholderText(_("e.g., 1,3,5 or 1-3"))
        self.custom_page_entry.setAccessibleName(_("Custom pages"))
        self.custom_page_entry.setAccessibleDescription(_("Enter page numbers or ranges"))
        self.custom_page_entry.setVisible(False)

        self.custom_label = QLabel(_("Pages"), self)
        self.custom_label.setObjectName("fieldLabel")
        self.custom_label.setBuddy(self.custom_page_entry)
        self.custom_label.setVisible(False)
        grid.addWidget(self.custom_label, 3, 0)
        grid.addWidget(self.custom_page_entry, 3, 1, 1, 2)

        self.position_combo = QComboBox(self)
        for value, label in get_position_choices():
            self.position_combo.addItem(label, value)
        default_position = getattr(
            self.default_appearance.position_preference,
            "value",
            PositionPreference.AUTO.value,
        )
        position_index = self.position_combo.findData(default_position)
        self.position_combo.setCurrentIndex(
            position_index if position_index >= 0 else self.position_combo.findData("auto")
        )
        self.position_combo.setAccessibleName(_("Signature position"))
        self.position_combo.setAccessibleDescription(
            _("Select where to place the signature on the page")
        )

        self.pos_label = QLabel(_("Position"), self)
        self.pos_label.setObjectName("fieldLabel")
        self.pos_label.setBuddy(self.position_combo)
        grid.addWidget(self.pos_label, 4, 0)
        grid.addWidget(self.position_combo, 4, 1)

        self.preview_button = QPushButton(_("Preview..."), self)
        self.preview_button.setObjectName("ghostButton")
        self.preview_button.setToolTip(_("Open the PDF preview to choose the signature position"))
        self.preview_button.setAccessibleName(_("Preview position"))
        self.preview_button.setAccessibleDescription(
            _("Open the PDF preview to choose the signature position")
        )
        icons.apply_icon(self.preview_button, "eye", tone="ink", size=16)
        grid.addWidget(self.preview_button, 4, 2)

        self.field_info_label = QLabel(self)
        self.field_info_label.setObjectName("caption")
        self.field_info_label.setWordWrap(True)
        self.field_info_label.setVisible(False)
        grid.addWidget(self.field_info_label, 5, 0, 1, 3)

        self.replace_appearance_checkbox = QCheckBox(
            _("Replace field appearance with stamp template"),
            form_card,
        )
        self.replace_appearance_checkbox.setChecked(
            bool(getattr(self.default_appearance, "replace_field_appearance", False))
        )
        self.replace_appearance_checkbox.setAccessibleName(
            _("Replace field appearance with stamp template")
        )
        self.replace_appearance_checkbox.setAccessibleDescription(
            _("When unchecked, the existing signature field appearance is preserved")
        )
        self.replace_appearance_checkbox.setToolTip(
            _(
                "Leave unchecked to preserve the existing field appearance (/AP). "
                "Enable to render the selected stamp template inside the field."
            )
        )
        form_layout.addWidget(self.replace_appearance_checkbox)

        # Set default page selection.
        default_page = self.default_appearance.page
        if default_page in ("last", "first", "all"):
            self._select_combo_data(self.page_combo, str(default_page))
        elif isinstance(default_page, str) and any(c in default_page for c in ",-"):
            self._select_combo_data(self.page_combo, "custom")
            self.custom_page_entry.setText(default_page)
            self.custom_label.setVisible(True)
            self.custom_page_entry.setVisible(True)
        else:
            self._select_combo_data(self.page_combo, "last")

        self.metadata_group = QGroupBox(_("Additional information"), self)
        info_layout = QFormLayout(self.metadata_group)
        info_layout.setContentsMargins(4, 0, 4, 2)
        info_layout.setHorizontalSpacing(16)
        info_layout.setVerticalSpacing(6)
        self.metadata_group.setAccessibleName(_("Additional information"))

        self.reason_entry = self._add_info_field(
            info_layout,
            _("Reason"),
            _("e.g., I approve this document"),
            _("Signature reason"),
            _("Enter the reason for signing"),
            getattr(settings, "default_signature_reason", "") or "",
        )
        self.location_entry = self._add_info_field(
            info_layout,
            _("Location"),
            _("e.g., New York, NY"),
            _("Signature location"),
            _("Enter the location where you are signing"),
            getattr(settings, "default_signature_location", "") or "",
        )
        self.contact_entry = self._add_info_field(
            info_layout,
            _("Contact Info"),
            _("e.g., email@company.com"),
            _("Contact information"),
            _("Enter your contact information"),
            getattr(settings, "default_signature_contact", "") or "",
        )

        left_layout.addWidget(form_card)

        self.pades_expectation_label = QLabel(self.pades_expectation_text, left_column)
        self.pades_expectation_label.setObjectName("padesExpectationLabel")
        self.pades_expectation_label.setWordWrap(True)
        self.pades_expectation_label.setMinimumWidth(0)
        self.pades_expectation_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        self.pades_expectation_label.setAccessibleName(_("Expected PAdES level"))
        self.pades_expectation_label.setAccessibleDescription(self.pades_expectation_details)
        self.pades_expectation_label.setToolTip(self.pades_expectation_details)
        left_layout.addWidget(self.pades_expectation_label)

        left_layout.addWidget(self.metadata_group)
        left_layout.addStretch(1)
        columns.addWidget(left_column, 1)

        preview_card = QFrame(self)
        preview_card.setObjectName("card")
        preview_layout = QVBoxLayout(preview_card)
        preview_layout.setContentsMargins(16, 16, 16, 16)
        preview_layout.setSpacing(10)

        self.preview_title = QLabel(_("Live preview"), preview_card)
        self.preview_title.setObjectName("sectionTitle")
        preview_layout.addWidget(self.preview_title)

        self.preview_panel = SignaturePreviewPanel(preview_card)
        self.preview_panel.set_files(self.preview_files, passwords=self._pdf_passwords)
        preview_layout.addWidget(self.preview_panel, 1)

        stamp_row = QHBoxLayout()
        stamp_row.setContentsMargins(0, 0, 0, 0)
        stamp_row.setSpacing(12)

        self.template_preview_label = QLabel(preview_card)
        self.template_preview_label.setObjectName("templatePreviewLabel")
        self.template_preview_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.template_preview_label.setWordWrap(True)
        self.template_preview_label.setFixedSize(200, 78)
        self.preview_label = self.template_preview_label
        stamp_row.addWidget(self.template_preview_label)

        self.template_tip_label = QLabel("", preview_card)
        self.template_tip_label.setObjectName("caption")
        self.template_tip_label.setWordWrap(True)
        stamp_row.addWidget(self.template_tip_label, 1)
        preview_layout.addLayout(stamp_row)

        self.position_summary_label = QLabel(preview_card)
        self.position_summary_label.setObjectName("caption")
        self.position_summary_label.setWordWrap(True)
        self.position_summary_label.setAccessibleDescription(
            _("Selected custom signature position")
        )
        self.position_summary_label.setVisible(False)
        preview_layout.addWidget(self.position_summary_label)
        columns.addWidget(preview_card, 1)

        layout.addLayout(columns, 1)

        footer = QFrame(self)
        footer.setObjectName("dialogFooter")
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(0, 12, 0, 0)
        footer_layout.setSpacing(8)
        footer_layout.addStretch(1)

        self.cancel_button = QPushButton(_("Cancel"), footer)
        self.cancel_button.setObjectName("ghostButton")
        self.cancel_button.setAccessibleName(_("Cancel"))
        self.cancel_button.setAutoDefault(False)
        footer_layout.addWidget(self.cancel_button)

        self.sign_button = QPushButton(_("Sign"), footer)
        self.sign_button.setObjectName("primaryButton")
        self.sign_button.setAccessibleName(_("Sign files"))
        icons.apply_icon(self.sign_button, "pen", tone="on_accent", size=16)
        self.sign_button.setDefault(True)
        self.sign_button.setAutoDefault(True)
        footer_layout.addWidget(self.sign_button)
        layout.addWidget(footer)

    def _add_info_field(
        self,
        form: QFormLayout,
        label_text: str,
        placeholder: str,
        accessible_name: str,
        accessible_description: str,
        default_value: str,
    ) -> QLineEdit:
        label = QLabel(label_text, self)
        label.setObjectName("caption")
        entry = QLineEdit(self)
        entry.setPlaceholderText(placeholder)
        entry.setAccessibleName(accessible_name)
        entry.setAccessibleDescription(accessible_description)
        if default_value:
            entry.setText(str(default_value))
        label.setBuddy(entry)
        form.addRow(label, entry)
        return entry

    def _connect_signals(self) -> None:
        self.field_combo.currentIndexChanged.connect(self._on_field_changed)
        self.template_combo.currentIndexChanged.connect(self._on_template_changed)
        self.page_combo.currentIndexChanged.connect(self._on_page_combo_changed)
        self.position_combo.currentIndexChanged.connect(self._on_position_changed)
        self.custom_page_entry.textChanged.connect(self._on_custom_page_text_changed)
        self.preview_button.clicked.connect(self._on_preview_clicked)
        self.replace_appearance_checkbox.toggled.connect(self._on_replace_appearance_toggled)
        self.cancel_button.clicked.connect(self.reject)
        self.sign_button.clicked.connect(self.accept)
        self._update_template_preview()
        self._refresh_live_preview()

    # -- Combo helpers ---------------------------------------------------

    @staticmethod
    def _select_combo_data(combo: QComboBox, value: str) -> bool:
        index = combo.findData(value)
        if index < 0:
            return False
        combo.setCurrentIndex(index)
        return True

    # -- Existing signature fields --------------------------------------

    def _load_signature_fields(self) -> list[SignatureFieldInfo]:
        """Discover existing signature fields across the preview files."""
        self._signature_fields = []
        self._fields_by_name = {}
        if not self.preview_files:
            return []
        field_lists: list[list[SignatureFieldInfo]] = []
        file_names: list[str] = []
        for raw_path in self.preview_files:
            try:
                path = raw_path if isinstance(raw_path, Path) else Path(raw_path)
            except (TypeError, ValueError, OSError):
                field_lists.append([])
                file_names.append("")
                continue
            file_names.append(path.name)
            try:
                discovered = list_signature_fields(
                    path,
                    password=self._password_for_path(path),
                )
                fields = [
                    item
                    for item in discovered or []
                    if isinstance(getattr(item, "name", None), str) and item.name
                ]
            except Exception as exc:
                logger.debug(f"Could not list signature fields for '{path}': {exc}")
                fields = []
            field_lists.append(fields)
        merged = intersect_signature_fields(field_lists, file_names)
        self._signature_fields = merged
        self._populate_field_combo()
        return merged

    def _populate_field_combo(self) -> None:
        self.field_combo.clear()
        self.field_combo.addItem(_("New signature field (automatic)"), NEW_FIELD_VALUE)
        self._fields_by_name = {}
        for field_info in self._signature_fields:
            name = str(field_info.name)
            self._fields_by_name[name] = field_info
            rejection = getattr(field_info, "rejection_reason", None)
            if rejection:
                label = _("{} — unavailable: {}").format(name, rejection)
            else:
                label = name
            self.field_combo.addItem(label, name)
            index = self.field_combo.count() - 1
            if rejection:
                item = self.field_combo.model().item(index)
                if item is not None:
                    item.setEnabled(False)
                    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
                self.field_combo.setItemData(index, str(rejection), Qt.ItemDataRole.ToolTipRole)
            else:
                self.field_combo.setItemData(
                    index,
                    format_signature_field_info(field_info),
                    Qt.ItemDataRole.ToolTipRole,
                )
        self.field_combo.setCurrentIndex(0)
        self._last_valid_field_index = 0

    def get_selected_field_name(self) -> str | None:
        """Return the chosen existing field name, or None for a new field."""
        value = self.field_combo.currentData()
        if isinstance(value, str) and value:
            return value
        return None

    def get_selected_field(self) -> SignatureFieldInfo | None:
        """Return metadata for the selected existing field, if any."""
        name = self.get_selected_field_name()
        if name is None:
            return None
        return self._fields_by_name.get(name)

    def _on_field_changed(self, index: int = -1) -> None:
        field_info = self.get_selected_field()
        if field_info is not None and field_info.rejection_reason:
            # Disabled entries must never become the active selection.
            previous = getattr(self, "_last_valid_field_index", 0)
            self.field_combo.blockSignals(True)
            try:
                self.field_combo.setCurrentIndex(previous)
            finally:
                self.field_combo.blockSignals(False)
            field_info = self.get_selected_field()
        if index >= 0:
            self._last_valid_field_index = self.field_combo.currentIndex()
        if field_info is None:
            self.field_info_label.setText("")
            self.field_info_label.setVisible(False)
        else:
            self.field_info_label.setText(format_signature_field_info(field_info))
            self.field_info_label.setVisible(True)
        self._update_position_options_visibility()
        self._refresh_live_preview()

    def _on_replace_appearance_toggled(self, _checked: bool = False) -> None:
        self._refresh_live_preview()

    def _on_template_changed(self, _index: int = -1) -> None:
        self._update_position_options_visibility()
        self._update_template_preview()
        self._refresh_live_preview()

    def _on_custom_page_text_changed(self, _text: str = "") -> None:
        self._refresh_live_preview()

    def _update_template_preview(self) -> None:
        if not hasattr(self, "template_preview_label"):
            return
        choice = self.get_selected_template_choice()
        if not choice:
            self.template_preview_label.clear()
            self.template_preview_label.setText(_("Text-only signature stamp"))
            self.template_tip_label.setText(
                _(
                    "No visible stamp will be added. The signature is embedded "
                    "invisibly with metadata only."
                )
            )
            return

        try:
            width_mm, height_mm = self._effective_dimensions(choice)
            self.template_tip_label.setText(
                _(
                    "Visible stamp ({width} × {height} mm). Use Preview to place it "
                    "manually on a page."
                ).format(
                    width=f"{width_mm:g}",
                    height=f"{height_mm:g}",
                )
            )
        except Exception as exc:
            logger.debug(f"Could not resolve template dimensions for '{choice}': {exc}")

        if choice == TEXT_STAMP_VALUE:
            self.template_preview_label.clear()
            self.template_preview_label.setText(_("Text-only signature stamp"))
            return

        template_id = choice
        try:
            template = load_template(template_id)
            if template is None:
                raise ValueError(f"Template not found: {template_id}")
            image = render_preview(
                template,
                width_px=280,
                templates_dir=get_builtin_templates_dir(),
            )
            has_qr_layer = any(
                getattr(layer, "type", None) == "qr"
                for layer in (getattr(template, "layers", None) or [])
            )
            preview_appearance = self._build_preview_appearance()
            if not has_qr_layer and bool(getattr(preview_appearance, "qr_enabled", False)):
                image = overlay_preview_qr_placeholder(
                    image,
                    getattr(preview_appearance, "qr_position", "left"),
                )
            pixmap = _pil_to_pixmap(image)
            if pixmap.isNull():
                raise ValueError("Empty preview")
            pixmap = pixmap.scaled(
                180,
                56,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            self.template_preview_label.setPixmap(pixmap)
            self.template_preview_label.setText("")
        except Exception as exc:
            logger.debug(f"Could not render template preview for '{template_id}': {exc}")
            self.template_preview_label.clear()
            self.template_preview_label.setText(_("Text-only signature stamp"))

    def _update_position_options_visibility(self) -> None:
        is_visible = bool(self.get_selected_template_choice())
        field_selected = self.get_selected_field() is not None

        for widget in (
            self.page_label,
            self.page_combo,
            self.pos_label,
            self.position_combo,
            self.preview_button,
        ):
            widget.setVisible(is_visible)
            widget.setEnabled(is_visible and not field_selected)

        if not is_visible:
            self.custom_label.setVisible(False)
            self.custom_page_entry.setVisible(False)
            self.custom_page_entry.setEnabled(False)
            self.position_summary_label.setVisible(False)
            self._custom_position = None
            if self._get_position_id() == CUSTOM_POSITION_ID:
                self._set_position_id(self._previous_position_id)
            return
        if field_selected:
            self.custom_label.setVisible(False)
            self.custom_page_entry.setVisible(False)
            self.custom_page_entry.setEnabled(False)
            self.position_summary_label.setVisible(False)
            return
        self.custom_page_entry.setEnabled(True)
        self._update_custom_page_visibility(focus=False)
        self._update_position_summary()

    def _on_page_combo_changed(self, _index: int = -1) -> None:
        self._update_custom_page_visibility(focus=True)
        self._refresh_live_preview()

    def _update_custom_page_visibility(self, *, focus: bool) -> None:
        is_custom = self._get_page_id() == "custom" and self.get_selected_field() is None
        self.custom_label.setVisible(is_custom)
        self.custom_page_entry.setVisible(is_custom)
        self.custom_page_entry.setEnabled(is_custom)
        if is_custom and focus:
            self.custom_page_entry.setFocus()

    def _get_page_id(self) -> str:
        page_id = self.page_combo.currentData()
        if isinstance(page_id, str) and page_id:
            return page_id
        return "last"

    def _get_position_id(self) -> str:
        position_id = self.position_combo.currentData()
        if isinstance(position_id, str) and position_id:
            return position_id
        return PositionPreference.AUTO.value

    def _position_id_from_combo(self, combo: QComboBox | None = None) -> str:
        source = combo if combo is not None else self.position_combo
        if source is None:
            return PositionPreference.AUTO.value
        position_id = source.currentData()
        if isinstance(position_id, str) and position_id:
            return position_id
        return PositionPreference.AUTO.value

    def _set_position_id(self, position_id: str) -> None:
        previous = self._updating_position
        self._updating_position = True
        try:
            self._select_combo_data(self.position_combo, position_id)
        finally:
            self._updating_position = previous

    def _resolve_page_spec(self) -> str:
        page_id = self._get_page_id()
        if page_id == "custom":
            text = self.custom_page_entry.text()
            text = text.strip() if isinstance(text, str) else ""
            return text or "last"
        return page_id

    # -- Preview integration ---------------------------------------------

    def _effective_dimensions(self, template_id: str) -> tuple[float, float]:
        fallback_width = float(self._text_default_appearance.width_mm)
        fallback_height = float(self._text_default_appearance.height_mm)
        if template_id in ("", TEXT_STAMP_VALUE):
            return fallback_width, fallback_height
        return resolve_template_dimensions(
            template_id,
            fallback_width,
            fallback_height,
        )

    def _first_preview_path(self) -> Path | None:
        if not self.preview_files:
            return None
        candidate = self.preview_files[0]
        if candidate is None:
            return None
        if isinstance(candidate, str) and not candidate.strip():
            return None
        try:
            path = candidate if isinstance(candidate, Path) else Path(candidate)
        except (TypeError, ValueError, OSError):
            return None
        if not str(path).strip() or str(path).strip() == ".":
            return None
        return path

    def _password_for_path(self, path: Path) -> str | None:
        return self._pdf_passwords.get(normalize_pdf_path(path))

    def _build_selected_appearance(self) -> SignatureAppearance:
        choice = self.get_selected_template_choice()
        width_mm, height_mm = self._effective_dimensions(choice)
        page = self._resolve_page_spec()
        position_id = self._get_position_id()
        custom = (
            self._custom_position
            if position_id == CUSTOM_POSITION_ID
            and isinstance(self._custom_position, CustomPosition)
            else None
        )
        if not choice:
            appearance = build_signature_appearance(
                self.default_appearance,
                "",
                page,
                position_id,
                custom,
                width_mm,
                height_mm,
                visible=False,
            )
        elif choice == TEXT_STAMP_VALUE:
            appearance = build_signature_appearance(
                self._text_default_appearance,
                TEXT_STAMP_VALUE,
                page,
                position_id,
                custom,
                width_mm,
                height_mm,
                visible=True,
            )
        else:
            base = self._base_for_template_choice(choice)
            appearance = build_signature_appearance(
                base,
                choice,
                page,
                position_id,
                custom,
                width_mm,
                height_mm,
                visible=True,
            )
        replace_checkbox = getattr(self, "replace_appearance_checkbox", None)
        replace_field_appearance = bool(replace_checkbox.isChecked()) if replace_checkbox else False
        if appearance.replace_field_appearance != replace_field_appearance:
            appearance = replace(
                appearance,
                replace_field_appearance=replace_field_appearance,
            )
        return appearance

    def _base_for_template_choice(self, choice: str) -> SignatureAppearance:
        base_template = getattr(self.default_appearance, "template", "") or ""
        if self._explicit_default_appearance and choice == base_template:
            return self.default_appearance
        raw_qr = bool(getattr(self._text_default_appearance, "qr_enabled", False))
        if bool(getattr(self.default_appearance, "qr_enabled", False)) == raw_qr:
            return self.default_appearance
        try:
            return replace(self.default_appearance, qr_enabled=raw_qr)
        except Exception:
            return self.default_appearance

    def _build_preview_appearance(self) -> SignatureAppearance:
        try:
            return self._build_selected_appearance()
        except Exception as exc:
            logger.debug(f"Could not build preview appearance: {exc}")
            return self.default_appearance

    def _refresh_live_preview(self, *_args: object) -> None:
        if not hasattr(self, "preview_panel"):
            return
        choice = self.get_selected_template_choice()
        template_id = self.get_selected_template()
        appearance = self._build_preview_appearance()
        custom = (
            self._custom_position
            if self._get_position_id() == CUSTOM_POSITION_ID
            and isinstance(self._custom_position, CustomPosition)
            else None
        )
        self.preview_panel.set_preview(
            template_id,
            self._resolve_page_spec(),
            bool(choice),
            appearance=appearance,
            custom_position=custom,
            field_info=self.get_selected_field(),
        )

    def _update_position_summary(self) -> None:
        if not hasattr(self, "position_summary_label"):
            return
        if self._get_position_id() == CUSTOM_POSITION_ID and isinstance(
            self._custom_position, CustomPosition
        ):
            self.position_summary_label.setText(
                _("Custom position: {}% from left, {}% from top").format(
                    round(self._custom_position.x * 100),
                    round(self._custom_position.y * 100),
                )
            )
            self.position_summary_label.setVisible(True)
        else:
            self.position_summary_label.setVisible(False)

    def _restore_previous_position(self, position_id: str | None = None) -> None:
        if position_id is not None:
            target = position_id
        elif self._preview_restore_position_id is not None:
            target = self._preview_restore_position_id
        else:
            target = self._previous_position_id or PositionPreference.AUTO.value
        if not isinstance(target, str) or not target:
            target = PositionPreference.AUTO.value
        self._set_position_id(target)
        if target != CUSTOM_POSITION_ID:
            self._previous_position_id = target
        self._preview_restore_position_id = None
        self._update_position_summary()
        self._refresh_live_preview()

    def _on_position_changed(self, _index: int = -1) -> None:
        if self._updating_position:
            return
        position_id = self._position_id_from_combo()
        if position_id == CUSTOM_POSITION_ID:
            self._open_position_preview(self._previous_position_id)
            self._refresh_live_preview()
            return
        self._previous_position_id = position_id
        self._preview_restore_position_id = None
        self._update_position_summary()
        self._refresh_live_preview()

    def _on_preview_clicked(self, _checked: bool = False) -> None:
        if self.get_selected_field() is not None:
            return
        choice = self.get_selected_template_choice()
        if not choice:
            return
        current_position = self._get_position_id()
        restore_id = (
            CUSTOM_POSITION_ID if current_position == CUSTOM_POSITION_ID else current_position
        )
        self._open_position_preview(restore_id)

    def _open_position_preview(self, restore_position_id: str | None = None) -> bool:
        choice = self.get_selected_template_choice()
        if not choice:
            self._restore_previous_position(restore_position_id)
            return False
        template_id = self.get_selected_template()

        pdf_path = self._first_preview_path()
        if pdf_path is None:
            self._restore_previous_position(restore_position_id)
            return False

        page_spec = self._resolve_page_spec()
        width_mm, height_mm = self._effective_dimensions(choice)
        preview_appearance = self._build_preview_appearance()
        qr_enabled = bool(getattr(preview_appearance, "qr_enabled", False))
        qr_position = getattr(preview_appearance, "qr_position", "left")
        if qr_position not in ("left", "right"):
            qr_position = "left"
        self._preview_restore_position_id = restore_position_id
        try:
            dialog = PositionPreviewDialog(
                parent=self,
                pdf_path=pdf_path,
                page_spec=page_spec,
                template_name=template_id,
                width_mm=width_mm,
                height_mm=height_mm,
                initial_position=self._custom_position,
                on_apply=self._on_preview_applied,
                on_cancel=self._on_preview_cancelled,
                file_count=len(self.preview_files),
                password=self._password_for_path(pdf_path),
                qr_enabled=qr_enabled,
                qr_position=qr_position,
            )
        except Exception as exc:
            logger.debug(f"Could not create position preview dialog: {exc}")
            self._restore_previous_position(restore_position_id)
            return False

        self._preview_dialog = dialog
        try:
            show_method = getattr(dialog, "show", None)
            if callable(show_method):
                show_method()
            else:
                fallback = getattr(dialog, "present", None) or getattr(dialog, "exec", None)
                if callable(fallback):
                    fallback()
        except Exception as exc:
            logger.debug(f"Could not present position preview dialog: {exc}")
            self._preview_dialog = None
            self._restore_previous_position(restore_position_id)
            return False
        return True

    def _on_preview_applied(self, position: CustomPosition) -> None:
        self._preview_dialog = None
        self._preview_restore_position_id = None
        if not isinstance(position, CustomPosition):
            return
        self._custom_position = position
        self._set_position_id(CUSTOM_POSITION_ID)
        self._update_position_summary()
        self._refresh_live_preview()

    def _on_preview_cancelled(self) -> None:
        self._preview_dialog = None
        self._restore_previous_position()

    # -- Public interface ------------------------------------------------

    def get_selected_template_choice(self) -> str:
        """Return the raw combo choice, including the text-stamp pseudo value."""
        choice = self.template_combo.currentData()
        return choice if isinstance(choice, str) else ""

    def get_selected_template(self) -> str:
        """Get the selected template name (empty for text stamp/invisible)."""
        choice = self.get_selected_template_choice()
        if choice in ("", TEXT_STAMP_VALUE):
            return ""
        return choice

    def get_signature_metadata(self) -> dict[str, str]:
        """Get signature metadata (reason, location, contact_info)."""
        return {
            "reason": self.reason_entry.text().strip(),
            "location": self.location_entry.text().strip(),
            "contact_info": self.contact_entry.text().strip(),
        }

    def get_appearance(self) -> SignatureAppearance:
        """Get the selected configuration."""
        return self._build_selected_appearance()

    def get_result(self) -> SignatureOptionsResult:
        """Return appearance, template and metadata as a result object."""
        appearance = self.get_appearance()
        return SignatureOptionsResult(
            appearance=appearance,
            template=self.get_selected_template(),
            metadata=self.get_signature_metadata(),
            field_name=self.get_selected_field_name(),
            visible=appearance.visible,
            page=appearance.page,
            pades_expectation=self.pades_expectation,
        )

    @classmethod
    def ask(
        cls,
        parent: QWidget | None = None,
        preview_files: list[Path] | None = None,
        default_appearance: SignatureAppearance | None = None,
        settings: Any = None,
        pdf_passwords: Mapping[Path, str] | None = None,
        certificate: Any = None,
        cert_chain_complete: bool | None = None,
    ) -> SignatureOptionsResult | None:
        """Show the dialog and return the collected result on accept."""
        dialog = cls(
            parent=parent,
            default_appearance=default_appearance,
            preview_files=preview_files,
            settings=settings,
            pdf_passwords=pdf_passwords,
            certificate=certificate,
            cert_chain_complete=cert_chain_complete,
        )
        if dialog.exec() == QDialog.DialogCode.Accepted:
            return dialog.get_result()
        return None
