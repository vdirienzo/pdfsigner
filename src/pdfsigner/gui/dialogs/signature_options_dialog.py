"""Qt dialog for configuring signature stamp, position and metadata."""

from __future__ import annotations

import io
from collections.abc import Mapping
from dataclasses import replace
from pathlib import Path
from typing import Any, Literal

from loguru import logger
from PIL import Image
from PySide6.QtCore import Qt
from PySide6.QtGui import QCloseEvent, QPixmap, QShowEvent
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.config.settings import get_settings
from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signature import get_builtin_templates_dir, load_template, render_preview
from pdfsigner.core.signer.appearance_defaults import appearance_from_settings
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.signer.signature_fields import (
    SignatureFieldInfo,
    field_has_seed_constraints,
    list_signature_fields,
)
from pdfsigner.core.signer.signing_plan import (
    SigningPlan,
    SigningPlanOverride,
    build_signing_plan,
)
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
    format_plan_placement,
    format_plan_status,
    format_plan_target,
    format_signature_field_info,
    get_page_choices,
    get_position_choices,
    get_template_choices,
    plan_defaults_from_settings,
    plan_output_conflicts,
    plan_predicted_outputs,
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
        plan: SigningPlan | None = None,
        overrides: Mapping[Path, SigningPlanOverride] | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("signatureOptionsDialog")
        self.setWindowTitle(_("Signature Options"))
        self.setModal(True)

        if plan is not None and not preview_files:
            preview_files = [entry.input_path for entry in plan.entries]
        self._initial_plan = plan
        self._plan = plan
        self._overrides: dict[Path, SigningPlanOverride] = {}
        self._pinned: set[Path] = set()
        self._skip_saved: dict[Path, SigningPlanOverride] = {}
        if overrides:
            for key, value in overrides.items():
                if not isinstance(value, SigningPlanOverride):
                    continue
                normalized_key = normalize_pdf_path(key)
                self._overrides[normalized_key] = value
                if value.appearance is not None or value.placement is not None:
                    self._pinned.add(normalized_key)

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
        if default_appearance is not None:
            resolved_default = default_appearance
        elif plan is not None:
            resolved_default = plan.defaults.appearance
        else:
            resolved_default = appearance_from_settings(settings_obj)
        self.default_appearance = resolved_default
        self._text_default_appearance = self._build_text_default_appearance(
            resolved_default,
            settings_obj,
        )
        self.preview_files: list[Path] = list(preview_files) if preview_files else []
        self._pdf_passwords: dict[Path, str] = normalize_pdf_passwords(pdf_passwords)
        self._batch_mode = len(self.preview_files) > 1
        self._fields_by_file: dict[Path, list[SignatureFieldInfo]] = {}
        self._row_combos: list[QComboBox] = []
        self._selected_row = 0
        self._updating_table = False
        self._updating_row_controls = False
        self._rebuilding_plan = False
        self._final_plan: SigningPlan | None = None
        self._single_status_shown = False
        self._controls_source: Path | None = None
        self._shared_control_state: dict[str, Any] | None = None

        if self._batch_mode:
            desired_size = (920, 680)
            minimum_size = (680, 520)
        elif self._first_preview_path() is not None:
            desired_size = (840, 640)
            minimum_size = (640, 500)
        else:
            desired_size = (740, 540)
            minimum_size = (600, 520)
        fitted_width, fitted_height = self._fit_initial_size(*desired_size)
        self.resize(fitted_width, fitted_height)
        self.setMinimumSize(
            min(minimum_size[0], fitted_width),
            min(minimum_size[1], fitted_height),
        )
        self.setSizeGripEnabled(True)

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
        self._shared_control_state = self._capture_control_state()
        self._load_signature_fields()
        self._connect_signals()
        self._update_position_options_visibility()
        self._refresh_live_preview()
        passwords_ref = self._pdf_passwords
        self.destroyed.connect(lambda *_args, p=passwords_ref: p.clear())

    @staticmethod
    def _fit_initial_size(width: int, height: int) -> tuple[int, int]:
        """Keep the initial dialog size inside the screen with visible margins."""
        screen = QApplication.primaryScreen()
        if screen is None:
            return width, height
        available = screen.availableGeometry()
        margin = 24
        max_width = max(320, available.width() - 2 * margin)
        max_height = max(360, available.height() - 2 * margin)
        return min(width, max_width), min(height, max_height)

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        self._center_on_screen()

    def _center_on_screen(self) -> None:
        """Center the dialog inside the available screen area, away from edges."""
        screen = self.screen() or QApplication.primaryScreen()
        if screen is None:
            return
        available = screen.availableGeometry()
        frame = self.frameGeometry()
        margin = 24
        x = available.x() + max(margin, (available.width() - frame.width()) // 2)
        y = available.y() + max(margin, (available.height() - frame.height()) // 2)
        max_x = available.x() + available.width() - margin - frame.width()
        max_y = available.y() + available.height() - margin - frame.height()
        x = max(available.x() + margin, min(x, max_x))
        y = max(available.y() + margin, min(y, max_y))
        self.move(x, y)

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
        if result == QDialog.DialogCode.Accepted:
            self._prepare_final_plan()
        self._clear_pdf_secrets()
        super().done(result)

    def accept(self) -> None:
        """Accept the dialog and forget in-memory PDF passwords."""
        button = getattr(self, "sign_button", None)
        if button is not None and not button.isEnabled():
            return
        self._prepare_final_plan()
        self._clear_pdf_secrets()
        super().accept()

    def _prepare_final_plan(self) -> SigningPlan | None:
        """Build and cache the final plan while passwords are still available."""
        if self._final_plan is not None:
            return self._final_plan
        if not self._batch_mode and self._initial_plan is None:
            return None
        if not self.preview_files:
            return None
        self._rebuild_plan()
        self._final_plan = self._plan
        return self._final_plan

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
        layout.setContentsMargins(16, 12, 16, 10)
        layout.setSpacing(10)

        self.header = DialogHeader(
            _("Signature options"),
            _("Choose the stamp, placement and metadata for this batch."),
            self,
        )
        layout.addWidget(self.header)

        self.scroll_area = QScrollArea(self)
        self.scroll_area.setObjectName("signingSheetScroll")
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setFrameShape(QFrame.Shape.NoFrame)
        self.scroll_area.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll_area.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)

        self.sheet_content = QWidget(self.scroll_area)
        self.sheet_content.setObjectName("signingSheet")
        content_layout = QVBoxLayout(self.sheet_content)
        content_layout.setContentsMargins(0, 0, 4, 0)
        content_layout.setSpacing(10)

        if self._batch_mode:
            self._build_plan_section(content_layout)

        columns = QHBoxLayout()
        columns.setContentsMargins(0, 0, 0, 0)
        columns.setSpacing(12)

        left_column = QWidget(self.sheet_content)
        left_column.setMinimumWidth(340)
        left_layout = QVBoxLayout(left_column)
        left_layout.setContentsMargins(0, 0, 0, 0)
        left_layout.setSpacing(8)

        form_card = QFrame(left_column)
        form_card.setObjectName("card")
        form_layout = QVBoxLayout(form_card)
        form_layout.setContentsMargins(14, 10, 14, 10)
        form_layout.setSpacing(6)

        self.placement_title = QLabel(_("Stamp and placement"), form_card)
        self.placement_title.setObjectName("sectionTitle")
        form_layout.addWidget(self.placement_title)

        self.edit_scope_label = QLabel("", form_card)
        self.edit_scope_label.setObjectName("scopeBadge")
        self.edit_scope_label.setWordWrap(True)
        self.edit_scope_label.setAccessibleName(_("Placement scope"))
        self.edit_scope_label.setVisible(False)
        form_layout.addWidget(self.edit_scope_label)

        grid = QGridLayout()
        grid.setHorizontalSpacing(10)
        grid.setVerticalSpacing(5)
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
        self.metadata_group.setObjectName("metadataGroup")
        info_layout = QFormLayout(self.metadata_group)
        info_layout.setContentsMargins(4, 0, 4, 2)
        info_layout.setHorizontalSpacing(12)
        info_layout.setVerticalSpacing(4)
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
        columns.addWidget(left_column, 3)

        preview_card = QFrame(self.sheet_content)
        preview_card.setObjectName("card")
        preview_card.setMinimumWidth(300)
        preview_layout = QVBoxLayout(preview_card)
        preview_layout.setContentsMargins(14, 12, 14, 12)
        preview_layout.setSpacing(8)

        self.preview_title = QLabel(_("Live preview"), preview_card)
        self.preview_title.setObjectName("sectionTitle")
        preview_layout.addWidget(self.preview_title)

        self.preview_panel = SignaturePreviewPanel(preview_card)
        self.preview_panel.set_files(self.preview_files, passwords=self._pdf_passwords)
        preview_layout.addWidget(self.preview_panel, 1)

        stamp_row = QHBoxLayout()
        stamp_row.setContentsMargins(0, 0, 0, 0)
        stamp_row.setSpacing(10)

        self.template_preview_label = QLabel(preview_card)
        self.template_preview_label.setObjectName("templatePreviewLabel")
        self.template_preview_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.template_preview_label.setWordWrap(True)
        self.template_preview_label.setFixedSize(156, 62)
        self.preview_label = self.template_preview_label
        stamp_row.addWidget(self.template_preview_label, 0, Qt.AlignmentFlag.AlignVCenter)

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
        columns.addWidget(preview_card, 2)

        content_layout.addLayout(columns, 1)
        self.scroll_area.setWidget(self.sheet_content)
        layout.addWidget(self.scroll_area, 1)

        footer = QFrame(self)
        footer.setObjectName("dialogFooter")
        footer_layout = QHBoxLayout(footer)
        footer_layout.setContentsMargins(0, 8, 0, 0)
        footer_layout.setSpacing(8)
        footer_layout.addStretch(1)

        self.cancel_button = QPushButton(_("Cancel"), footer)
        self.cancel_button.setObjectName("ghostButton")
        self.cancel_button.setAccessibleName(_("Cancel"))
        self.cancel_button.setAutoDefault(False)
        footer_layout.addWidget(self.cancel_button)

        self.sign_button = QPushButton(_("Continue") if self._batch_mode else _("Sign"), footer)
        self.sign_button.setObjectName("primaryButton")
        self.sign_button.setAccessibleName(
            _("Continue with signing") if self._batch_mode else _("Sign files")
        )
        icons.apply_icon(self.sign_button, "pen", tone="on_accent", size=16)
        self.sign_button.setDefault(True)
        self.sign_button.setAutoDefault(True)
        footer_layout.addWidget(self.sign_button)
        layout.addWidget(footer)

    def _build_plan_section(self, parent_layout: QVBoxLayout) -> None:
        """Build the compact per-file plan table for batch signing."""
        self.plan_section = QFrame(self)
        self.plan_section.setObjectName("card")
        plan_layout = QVBoxLayout(self.plan_section)
        plan_layout.setContentsMargins(12, 8, 12, 8)
        plan_layout.setSpacing(5)

        plan_header = QHBoxLayout()
        plan_header.setContentsMargins(0, 0, 0, 0)
        plan_header.setSpacing(10)

        self.plan_title = QLabel(_("Signing plan"), self.plan_section)
        self.plan_title.setObjectName("sectionTitle")
        plan_header.addWidget(self.plan_title)
        plan_header.addStretch(1)

        self.skip_file_checkbox = QCheckBox(_("Skip this file"), self.plan_section)
        self.skip_file_checkbox.setAccessibleName(_("Skip this file"))
        self.skip_file_checkbox.setToolTip(_("Exclude this file from batch signing."))
        plan_header.addWidget(self.skip_file_checkbox)

        self.pin_override_checkbox = QCheckBox(_("Customize this file"), self.plan_section)
        self.customize_file_checkbox = self.pin_override_checkbox
        self.pin_override_checkbox.setAccessibleName(_("Customize this file"))
        self.pin_override_checkbox.setToolTip(
            _("Edit stamp and placement for this file only; other files keep the shared options.")
        )
        plan_header.addWidget(self.pin_override_checkbox)
        plan_layout.addLayout(plan_header)

        self.plan_table = QTableWidget(0, 4, self.plan_section)
        self.plan_table.setHorizontalHeaderLabels(
            [_("File"), _("Target"), _("Placement"), _("Status")]
        )
        self.plan_table.setAccessibleName(_("Per-file signing plan"))
        self.plan_table.setAccessibleDescription(
            _("Review and adjust the signing target, placement and status for each file.")
        )
        self.plan_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.plan_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.plan_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.plan_table.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.plan_table.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.plan_table.verticalHeader().setVisible(False)
        self.plan_table.verticalHeader().setDefaultSectionSize(30)
        self.plan_table.horizontalHeader().setFixedHeight(28)
        self.plan_table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.plan_table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        self.plan_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.plan_table.horizontalHeader().setSectionResizeMode(
            3, QHeaderView.ResizeMode.ResizeToContents
        )
        self.plan_table.setMinimumHeight(88)
        plan_layout.addWidget(self.plan_table)

        summary_row = QHBoxLayout()
        summary_row.setContentsMargins(0, 0, 0, 0)
        summary_row.setSpacing(12)

        self.plan_outputs_label = QLabel(self.plan_section)
        self.plan_outputs_label.setObjectName("caption")
        self.plan_outputs_label.setWordWrap(False)
        self.plan_outputs_label.setMinimumWidth(0)
        self.plan_outputs_label.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        self.plan_outputs_label.setAccessibleName(_("Predicted outputs"))
        summary_row.addWidget(self.plan_outputs_label, 3)

        self.plan_conflicts_label = QLabel(self.plan_section)
        self.plan_conflicts_label.setObjectName("caption")
        self.plan_conflicts_label.setWordWrap(False)
        self.plan_conflicts_label.setMinimumWidth(0)
        self.plan_conflicts_label.setSizePolicy(
            QSizePolicy.Policy.Ignored, QSizePolicy.Policy.Preferred
        )
        self.plan_conflicts_label.setAccessibleName(_("Predicted output conflicts"))
        summary_row.addWidget(self.plan_conflicts_label, 2)
        plan_layout.addLayout(summary_row)
        parent_layout.addWidget(self.plan_section)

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
        if self._batch_mode:
            self.plan_table.itemSelectionChanged.connect(self._on_plan_row_selected)
            self.pin_override_checkbox.toggled.connect(self._on_pin_toggled)
            self.skip_file_checkbox.toggled.connect(self._on_skip_toggled)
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

    # -- Per-row control state (batch customization) ---------------------

    def _capture_control_state(self) -> dict[str, Any]:
        choice = self.template_combo.currentData()
        return {
            "template_choice": choice if isinstance(choice, str) else "",
            "page_id": self._get_page_id(),
            "custom_page": self.custom_page_entry.text(),
            "position_id": self._get_position_id(),
            "custom_position": self._custom_position,
            "previous_position_id": self._previous_position_id,
            "replace_field_appearance": bool(self.replace_appearance_checkbox.isChecked()),
        }

    def _control_state_from_appearance(
        self,
        appearance: SignatureAppearance,
        *,
        fallback_previous: str | None = None,
    ) -> dict[str, Any]:
        if not appearance.visible:
            template_choice = ""
        elif getattr(appearance, "template", ""):
            template_choice = str(appearance.template)
        else:
            template_choice = TEXT_STAMP_VALUE
        raw_page = getattr(appearance, "page", "last")
        if isinstance(raw_page, str) and raw_page in ("last", "first", "all"):
            page_id = raw_page
            custom_page = ""
        elif raw_page == "custom":
            page_id = "custom"
            custom_page = ""
        else:
            page_id = "custom"
            custom_page = "" if raw_page is None else str(raw_page)
        preference = getattr(appearance, "position_preference", PositionPreference.AUTO)
        custom = getattr(appearance, "custom_position", None)
        if preference is PositionPreference.CUSTOM and isinstance(custom, CustomPosition):
            position_id = CUSTOM_POSITION_ID
            custom_position = custom
        else:
            raw_position = getattr(preference, "value", preference)
            position_id = raw_position if isinstance(raw_position, str) and raw_position else "auto"
            if position_id == CUSTOM_POSITION_ID:
                position_id = PositionPreference.AUTO.value
            custom_position = None
        previous = fallback_previous or self._previous_position_id
        if position_id != CUSTOM_POSITION_ID:
            previous = position_id
        elif not isinstance(previous, str) or previous == CUSTOM_POSITION_ID:
            previous = PositionPreference.AUTO.value
        return {
            "template_choice": template_choice,
            "page_id": page_id,
            "custom_page": custom_page,
            "position_id": position_id,
            "custom_position": custom_position,
            "previous_position_id": previous,
            "replace_field_appearance": bool(
                getattr(appearance, "replace_field_appearance", False)
            ),
        }

    def _apply_control_state(self, state: Mapping[str, Any]) -> None:
        widgets = (
            self.template_combo,
            self.page_combo,
            self.custom_page_entry,
            self.position_combo,
            self.replace_appearance_checkbox,
        )
        blocked = [widget.blockSignals(True) for widget in widgets]
        try:
            choice = state.get("template_choice", "")
            if isinstance(choice, str):
                index = self.template_combo.findData(choice)
                if index < 0 and choice not in ("", TEXT_STAMP_VALUE):
                    self.template_combo.addItem(choice, choice)
                    index = self.template_combo.count() - 1
                self.template_combo.setCurrentIndex(index if index >= 0 else 0)
            page_id = state.get("page_id", "last")
            if isinstance(page_id, str) and page_id:
                self._select_combo_data(self.page_combo, page_id)
            self.custom_page_entry.setText(str(state.get("custom_page", "") or ""))
            position_id = state.get("position_id", PositionPreference.AUTO.value)
            if isinstance(position_id, str) and position_id:
                self._select_combo_data(self.position_combo, position_id)
            custom = state.get("custom_position")
            self._custom_position = custom if isinstance(custom, CustomPosition) else None
            previous = state.get("previous_position_id")
            if self._get_position_id() == CUSTOM_POSITION_ID and self._custom_position is None:
                fallback = (
                    previous
                    if isinstance(previous, str) and previous
                    else PositionPreference.AUTO.value
                )
                if fallback == CUSTOM_POSITION_ID:
                    fallback = PositionPreference.AUTO.value
                self._select_combo_data(self.position_combo, fallback)
            if self._get_position_id() != CUSTOM_POSITION_ID:
                self._custom_position = None
                if isinstance(previous, str) and previous and previous != CUSTOM_POSITION_ID:
                    self._previous_position_id = previous
                else:
                    self._previous_position_id = self._get_position_id()
            elif isinstance(previous, str) and previous and previous != CUSTOM_POSITION_ID:
                self._previous_position_id = previous
            self.replace_appearance_checkbox.setChecked(
                bool(state.get("replace_field_appearance", False))
            )
        finally:
            for widget, was_blocked in zip(widgets, blocked):
                widget.blockSignals(was_blocked)
        self._update_position_options_visibility()
        self._update_template_preview()
        self._update_position_summary()

    @staticmethod
    def _state_page_spec(state: Mapping[str, Any]) -> str:
        page_id = state.get("page_id", "last")
        if page_id == "custom":
            text = str(state.get("custom_page", "") or "").strip()
            return text or "last"
        return page_id if isinstance(page_id, str) and page_id else "last"

    def _build_appearance_from_state(self, state: Mapping[str, Any]) -> SignatureAppearance:
        raw_choice = state.get("template_choice", "")
        choice = raw_choice if isinstance(raw_choice, str) else ""
        page = self._state_page_spec(state)
        raw_position = state.get("position_id", PositionPreference.AUTO.value)
        position_id = (
            raw_position
            if isinstance(raw_position, str) and raw_position
            else PositionPreference.AUTO.value
        )
        custom = state.get("custom_position")
        if position_id == CUSTOM_POSITION_ID and not isinstance(custom, CustomPosition):
            position_id = PositionPreference.AUTO.value
            custom = None
        return self._build_appearance_from_choices(
            choice,
            page,
            position_id,
            custom if position_id == CUSTOM_POSITION_ID else None,
            bool(state.get("replace_field_appearance", False)),
        )

    def _shared_state(self) -> dict[str, Any]:
        if self._controls_source is None or self._shared_control_state is None:
            return self._capture_control_state()
        return self._shared_control_state

    def _get_shared_appearance(self) -> SignatureAppearance:
        if self._controls_source is None:
            return self._build_selected_appearance()
        return self._build_appearance_from_state(self._shared_state())

    def _get_shared_template_choice(self) -> str:
        if self._controls_source is None:
            return self.get_selected_template_choice()
        choice = self._shared_state().get("template_choice", "")
        return choice if isinstance(choice, str) else ""

    def _get_shared_template(self) -> str:
        choice = self._get_shared_template_choice()
        if choice in ("", TEXT_STAMP_VALUE):
            return ""
        return choice

    # -- Existing signature fields --------------------------------------

    def _load_signature_fields(self) -> list[SignatureFieldInfo]:
        """Discover existing signature fields per preview file (no intersection)."""
        self._signature_fields = []
        self._fields_by_name = {}
        self._fields_by_file = {}
        if not self.preview_files:
            if self._batch_mode:
                self._populate_plan_table()
            return []
        for raw_path in self.preview_files:
            try:
                path = raw_path if isinstance(raw_path, Path) else Path(raw_path)
            except (TypeError, ValueError, OSError):
                continue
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
            self._fields_by_file[normalize_pdf_path(path)] = fields
        if self._batch_mode:
            if self._plan is None:
                self._rebuild_plan()
            self._populate_plan_table()
            self._update_plan_summary()
            self._update_sign_button_state()
            self._select_plan_row(0)
            return []
        first = self.preview_files[0]
        try:
            first_key = normalize_pdf_path(first)
        except (TypeError, ValueError, OSError):
            first_key = None
        self._signature_fields = self._fields_by_file.get(first_key, []) if first_key else []
        initial_entry = None
        if self._initial_plan is not None and self._initial_plan.entries:
            initial_entry = self._initial_plan.entries[0]
        if initial_entry is not None and initial_entry.status in ("needs_choice", "blocked"):
            self._populate_field_combo(select_none=True)
            if initial_entry.status == "blocked":
                self.field_combo.setPlaceholderText(_("Choose a target…"))
        elif (
            initial_entry is not None
            and initial_entry.status == "ready"
            and initial_entry.target == "field"
            and initial_entry.field_name
        ):
            self._populate_field_combo(selected=initial_entry.field_name)
        else:
            self._populate_field_combo()
        if self._initial_plan is not None:
            self._rebuild_plan()
            self._update_sign_button_state()
            self._update_single_plan_status_label()
        return self._signature_fields

    def _populate_field_combo(
        self,
        selected: str | None = None,
        *,
        select_none: bool = False,
    ) -> None:
        self.field_combo.blockSignals(True)
        try:
            self.field_combo.clear()
            self.field_combo.addItem(_("New signature field (automatic)"), NEW_FIELD_VALUE)
            self._fields_by_name = {}
            for field_info in self._signature_fields:
                name = str(field_info.name)
                self._fields_by_name[name] = field_info
                rejection = getattr(field_info, "rejection_reason", None)
                seed_blocked = field_has_seed_constraints(field_info)
                if rejection:
                    label = _("{} — unavailable: {}").format(name, rejection)
                elif seed_blocked:
                    label = _("{} — unavailable: {}").format(
                        name,
                        _("Seed value constraints require explicit handling"),
                    )
                else:
                    label = name
                self.field_combo.addItem(label, name)
                index = self.field_combo.count() - 1
                if rejection or seed_blocked:
                    item = self.field_combo.model().item(index)
                    if item is not None:
                        item.setEnabled(False)
                        item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
                    reason = (
                        str(rejection)
                        if rejection
                        else _("Seed value constraints require explicit handling")
                    )
                    self.field_combo.setItemData(index, reason, Qt.ItemDataRole.ToolTipRole)
                else:
                    self.field_combo.setItemData(
                        index,
                        format_signature_field_info(field_info),
                        Qt.ItemDataRole.ToolTipRole,
                    )
            if select_none:
                self.field_combo.setCurrentIndex(-1)
                self._last_valid_field_index = 0
            elif selected:
                index = self.field_combo.findData(selected)
                self.field_combo.setCurrentIndex(index if index >= 0 else 0)
                self._last_valid_field_index = self.field_combo.currentIndex()
            else:
                self.field_combo.setCurrentIndex(0)
                self._last_valid_field_index = 0
        finally:
            self.field_combo.blockSignals(False)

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
        if (
            self._batch_mode
            and not self._updating_row_controls
            and not self._updating_table
            and index >= 0
        ):
            self._apply_selected_row_choice(
                field_name=self.get_selected_field_name(),
            )
            return
        if (
            not self._batch_mode
            and self._initial_plan is not None
            and self._plan is not None
            and not self._updating_row_controls
            and index >= 0
        ):
            self._rebuild_plan()
            self._update_sign_button_state()
            self._update_single_plan_status_label()
        self._update_position_options_visibility()
        self._refresh_live_preview()

    def _on_replace_appearance_toggled(self, _checked: bool = False) -> None:
        if self._batch_mode and not self._rebuilding_plan:
            self._persist_selected_custom_controls()
            self._rebuild_plan_and_refresh(selected_row=self._selected_row)
            return
        self._refresh_live_preview()

    def _on_template_changed(self, _index: int = -1) -> None:
        self._update_position_options_visibility()
        self._update_template_preview()
        if self._batch_mode and not self._rebuilding_plan:
            self._persist_selected_custom_controls()
            self._rebuild_plan_and_refresh(selected_row=self._selected_row)
            return
        self._refresh_live_preview()

    def _on_custom_page_text_changed(self, _text: str = "") -> None:
        if self._batch_mode and not self._rebuilding_plan:
            self._persist_selected_custom_controls()
            self._rebuild_plan_and_refresh(selected_row=self._selected_row)
            return
        self._refresh_live_preview()

    # -- Batch signing plan ----------------------------------------------

    def _fields_for_path(self, path: Path) -> list[SignatureFieldInfo]:
        try:
            key = normalize_pdf_path(path)
        except (TypeError, ValueError, OSError):
            return []
        return list(self._fields_by_file.get(key, []))

    def _selected_entry(self):
        if not self._batch_mode or self._plan is None or not self._plan.entries:
            return None
        row = max(0, min(self._selected_row, len(self._plan.entries) - 1))
        return self._plan.entries[row]

    def _is_customized_key(self, key: Path) -> bool:
        if key not in self._pinned:
            return False
        override = self._overrides.get(key)
        if override is None:
            return False
        if override.skip or override.target == "skip":
            return False
        return override.appearance is not None or override.placement is not None

    def _selected_row_is_customized(self) -> bool:
        entry = self._selected_entry()
        if entry is None:
            return False
        try:
            key = normalize_pdf_path(entry.input_path)
        except (TypeError, ValueError, OSError):
            return False
        return self._is_customized_key(key)

    def _persist_selected_custom_controls(self) -> None:
        if not self._selected_row_is_customized():
            return
        entry = self._selected_entry()
        if entry is None:
            return
        key = normalize_pdf_path(entry.input_path)
        existing = self._overrides.get(key)
        if existing is not None and (existing.skip or existing.target == "skip"):
            return
        try:
            appearance = self._build_selected_appearance()
        except ValueError:
            return
        target = existing.target if existing is not None else "auto"
        field_name = existing.field_name if existing is not None else None
        self._overrides[key] = SigningPlanOverride(
            target=target,
            field_name=field_name,
            placement=None,
            appearance=appearance,
            skip=existing.skip if existing is not None else False,
        )

    def _update_scope_label(self) -> None:
        label = getattr(self, "edit_scope_label", None)
        if label is None:
            return
        if not self._batch_mode:
            label.setVisible(False)
            return
        entry = self._selected_entry()
        if entry is None:
            label.setVisible(False)
            return
        if self._selected_row_is_customized():
            label.setText(_("Applies only to: {file}").format(file=entry.input_path.name))
            label.setToolTip(str(entry.input_path))
        else:
            label.setText(_("Applies to: all files"))
            label.setToolTip(_("Change placement here for every file that is not customized."))
        label.setVisible(True)

    def _current_plan_defaults(self, metadata: Mapping[str, str] | None = None):
        base = self._initial_plan.defaults if self._initial_plan is not None else None
        defaults = plan_defaults_from_settings(
            self._settings,
            appearance=self._get_shared_appearance(),
            template=self._get_shared_template(),
            metadata=metadata if metadata is not None else self.get_signature_metadata(),
            overwrite=base.overwrite if base is not None else None,
            output_dir=base.output_dir if base is not None else None,
            embed_ltv=base.embed_ltv if base is not None else None,
            cert_id=base.cert_id if base is not None else None,
        )
        if base is not None:
            defaults = replace(
                defaults,
                output_suffix=base.output_suffix,
                add_archive_ts=base.add_archive_ts,
                archive_ts_tsa_urls=base.archive_ts_tsa_urls,
            )
        return defaults

    def _overrides_for_build(self) -> dict[Path, SigningPlanOverride]:
        if not self._batch_mode:
            if self._initial_plan is None or not self.preview_files:
                return {}
            path = self.preview_files[0]
            field_name = self.get_selected_field_name()
            if field_name:
                return {path: SigningPlanOverride(target="field", field_name=field_name)}
            if self.field_combo.currentIndex() < 0:
                return {}
            return {path: SigningPlanOverride(target="new")}
        return {normalize_pdf_path(path): override for path, override in self._overrides.items()}

    def _rebuild_plan(self, metadata: Mapping[str, str] | None = None) -> None:
        if not self.preview_files:
            return
        if not self._batch_mode and self._initial_plan is None:
            return
        was_rebuilding = self._rebuilding_plan
        self._rebuilding_plan = True
        try:
            defaults = self._current_plan_defaults(metadata=metadata)
            overrides = self._overrides_for_build()
            self._plan = build_signing_plan(
                self.preview_files,
                self._pdf_passwords,
                defaults,
                overrides,
            )
        finally:
            self._rebuilding_plan = was_rebuilding

    def _rebuild_plan_and_refresh(self, selected_row: int | None = None) -> None:
        if not self._batch_mode:
            if self._initial_plan is not None:
                self._rebuild_plan()
            self._update_sign_button_state()
            if self._initial_plan is not None:
                self._update_single_plan_status_label()
            self._update_position_options_visibility()
            self._refresh_live_preview()
            return
        if self._rebuilding_plan:
            return
        row = self._selected_row if selected_row is None else selected_row
        self._rebuild_plan()
        if hasattr(self, "plan_table"):
            self._populate_plan_table()
            self._update_plan_summary()
            self._update_sign_button_state()
            self._select_plan_row(row)

    def _build_target_combo(self, row: int, entry) -> QComboBox:
        combo = QComboBox(self.plan_table)
        combo.setAccessibleName(_("Target for {file}").format(file=entry.input_path.name))
        combo.setAccessibleDescription(
            _("Choose an existing signature field or create a new signature field")
        )
        combo.setProperty("plan_row", row)
        key = normalize_pdf_path(entry.input_path)
        override = self._overrides.get(key)
        resolved: str | None = None
        if override is not None:
            if override.skip or override.target == "skip":
                resolved = None
            elif override.target == "field" and override.field_name:
                resolved = override.field_name
            elif override.target == "new":
                resolved = NEW_FIELD_VALUE
        if resolved is None:
            if entry.status == "ready" and entry.target == "field" and entry.field_name:
                resolved = entry.field_name
            elif entry.status == "ready" and entry.target == "new":
                resolved = NEW_FIELD_VALUE
        if resolved is None:
            combo.addItem(_("Choose a field…"), "__choose__")
        for field_info in self._fields_for_path(entry.input_path):
            name = str(field_info.name)
            rejection = getattr(field_info, "rejection_reason", None)
            if rejection:
                label = _("{} — unavailable: {}").format(name, rejection)
            else:
                label = name
            combo.addItem(label, name)
            index = combo.count() - 1
            if rejection or field_has_seed_constraints(field_info):
                item = combo.model().item(index)
                if item is not None:
                    item.setEnabled(False)
                    item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsSelectable)
                reason = rejection or _("Seed value constraints require explicit handling")
                combo.setItemData(index, str(reason), Qt.ItemDataRole.ToolTipRole)
            else:
                combo.setItemData(
                    index,
                    format_signature_field_info(field_info),
                    Qt.ItemDataRole.ToolTipRole,
                )
        combo.addItem(_("New signature field"), NEW_FIELD_VALUE)
        if resolved is not None:
            index = combo.findData(resolved)
            combo.setCurrentIndex(index if index >= 0 else 0)
        else:
            combo.setCurrentIndex(0)
        if entry.status == "blocked" and entry.target == "blocked" and not combo.count():
            combo.setEnabled(False)
        combo.currentIndexChanged.connect(
            lambda _index, source=combo: self._on_row_target_combo_changed(source)
        )
        return combo

    def _populate_plan_table(self) -> None:
        if not hasattr(self, "plan_table"):
            return
        entries = self._plan.entries if self._plan is not None else ()
        self._updating_table = True
        try:
            self.plan_table.blockSignals(True)
            self.plan_table.setRowCount(0)
            self.plan_table.setRowCount(len(entries))
            self._row_combos = []
            for row, entry in enumerate(entries):
                file_item = QTableWidgetItem(entry.input_path.name)
                file_item.setToolTip(str(entry.input_path))
                file_item.setFlags(file_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                self.plan_table.setItem(row, 0, file_item)

                if entry.status == "skipped":
                    target_item = QTableWidgetItem(_("Skipped"))
                    target_item.setFlags(target_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                    target_item.setToolTip(format_plan_status(entry))
                    self.plan_table.setItem(row, 1, target_item)
                else:
                    target_item = QTableWidgetItem(format_plan_target(entry))
                    target_item.setFlags(target_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                    target_item.setToolTip(format_plan_status(entry))
                    self.plan_table.setItem(row, 1, target_item)
                    combo = self._build_target_combo(row, entry)
                    self._row_combos.append(combo)
                    self.plan_table.setCellWidget(row, 1, combo)

                placement_text = format_plan_placement(entry)
                customized = self._is_customized_key(normalize_pdf_path(entry.input_path))
                custom_position = getattr(entry.appearance, "custom_position", None)
                shows_custom_position = (
                    customized
                    and entry.appearance is not None
                    and entry.appearance.position_preference is PositionPreference.CUSTOM
                    and isinstance(custom_position, CustomPosition)
                )
                if customized and not shows_custom_position:
                    placement_text = f"{placement_text} · {_('Custom')}"
                placement_item = QTableWidgetItem(placement_text)
                placement_item.setFlags(placement_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                if entry.output_hint is not None:
                    placement_item.setToolTip(
                        _("Predicted output: {output}").format(output=entry.output_hint)
                    )
                self.plan_table.setItem(row, 2, placement_item)

                status_item = QTableWidgetItem(format_plan_status(entry))
                status_item.setFlags(status_item.flags() & ~Qt.ItemFlag.ItemIsEditable)
                details = list(entry.blockers) + list(entry.warnings)
                if entry.output_hint is not None:
                    details.append(_("Predicted output: {output}").format(output=entry.output_hint))
                status_item.setToolTip("\n".join(details))
                self.plan_table.setItem(row, 3, status_item)
            self._fit_plan_table_height()
            self.plan_table.blockSignals(False)
        finally:
            self._updating_table = False

    def _fit_plan_table_height(self) -> None:
        """Size the plan table to its rows, capped so long batches stay compact."""
        if not hasattr(self, "plan_table"):
            return
        rows = self.plan_table.rowCount()
        row_height = 30
        for row in range(rows):
            widget = self.plan_table.cellWidget(row, 1)
            if widget is not None:
                row_height = max(row_height, widget.sizeHint().height() + 2)
        self.plan_table.verticalHeader().setDefaultSectionSize(row_height)
        header_height = self.plan_table.horizontalHeader().height() or 28
        border = 2 * max(2, self.plan_table.frameWidth())
        content_height = header_height + rows * row_height + border + 2
        max_height = header_height + 4 * row_height + border + 2
        self.plan_table.setFixedHeight(max(88, min(content_height, max_height)) if rows else 96)

    def _select_plan_row(self, row: int) -> None:
        if not hasattr(self, "plan_table") or not self._plan or not self._plan.entries:
            return
        target_row = max(0, min(int(row), len(self._plan.entries) - 1))
        self._selected_row = target_row
        self._updating_table = True
        try:
            self.plan_table.selectRow(target_row)
            self.plan_table.setCurrentCell(target_row, 0)
        finally:
            self._updating_table = False
        self._load_selected_row_controls()

    def _on_plan_row_selected(self) -> None:
        if self._updating_table or not hasattr(self, "plan_table"):
            return
        rows = self.plan_table.selectionModel().selectedRows()
        row = rows[0].row() if rows else self.plan_table.currentRow()
        if row < 0:
            return
        if self._plan is None or row >= len(self._plan.entries):
            return
        self._selected_row = row
        self._load_selected_row_controls()

    def _load_selected_row_controls(self) -> None:
        if not self._batch_mode or self._plan is None:
            return
        if not self._plan.entries:
            return
        row = max(0, min(self._selected_row, len(self._plan.entries) - 1))
        self._selected_row = row
        entry = self._plan.entries[row]
        key = normalize_pdf_path(entry.input_path)
        override = self._overrides.get(key)
        fields = self._fields_for_path(entry.input_path)
        self._signature_fields = fields
        selected_field: str | None = None
        select_none = False
        if override is not None:
            if override.target == "field" and override.field_name:
                selected_field = override.field_name
            elif override.target == "new":
                selected_field = None
            elif override.target == "auto" and entry.field_name:
                selected_field = entry.field_name
        elif entry.status == "ready" and entry.target == "field":
            selected_field = entry.field_name
        elif entry.status == "needs_choice":
            select_none = True
        elif entry.status == "blocked" and entry.target == "blocked":
            select_none = True
        self._updating_row_controls = True
        try:
            self._populate_field_combo(selected=selected_field, select_none=select_none)
        finally:
            self._updating_row_controls = False
        selected_info = self.get_selected_field()
        if selected_info is None:
            self.field_info_label.setText("")
            self.field_info_label.setVisible(False)
        else:
            self.field_info_label.setText(format_signature_field_info(selected_info))
            self.field_info_label.setVisible(True)
        customized = self._is_customized_key(key)
        if self._controls_source is None:
            self._shared_control_state = self._capture_control_state()
        if customized:
            appearance = override.appearance if override is not None else None
            fallback_previous: str | None = None
            if self._shared_control_state is not None:
                raw_previous = self._shared_control_state.get("previous_position_id")
                if isinstance(raw_previous, str) and raw_previous:
                    fallback_previous = raw_previous
            if appearance is not None:
                self._apply_control_state(
                    self._control_state_from_appearance(
                        appearance,
                        fallback_previous=fallback_previous,
                    )
                )
            elif self._shared_control_state is not None:
                self._apply_control_state(self._shared_control_state)
            self._controls_source = key
        else:
            if self._shared_control_state is not None:
                self._apply_control_state(self._shared_control_state)
            self._controls_source = None
        self._updating_table = True
        try:
            self.pin_override_checkbox.blockSignals(True)
            self.pin_override_checkbox.setChecked(key in self._pinned)
            self.pin_override_checkbox.setEnabled(entry.status != "skipped")
            self.pin_override_checkbox.blockSignals(False)
            self.skip_file_checkbox.blockSignals(True)
            self.skip_file_checkbox.setChecked(entry.status == "skipped")
            self.skip_file_checkbox.blockSignals(False)
            self.skip_file_checkbox.setEnabled(True)
        finally:
            self._updating_table = False
        self._update_scope_label()
        self._update_position_options_visibility()
        self._refresh_live_preview()

    def _apply_selected_row_choice(self, *, field_name: str | None) -> None:
        if not self._batch_mode or self._plan is None or not self._plan.entries:
            return
        row = max(0, min(self._selected_row, len(self._plan.entries) - 1))
        entry = self._plan.entries[row]
        key = normalize_pdf_path(entry.input_path)
        existing = self._overrides.get(key)
        target: Literal["field", "new"] = "field" if field_name else "new"
        keep_pinned = key in self._pinned and existing is not None
        placement = existing.placement if keep_pinned and existing is not None else None
        appearance = existing.appearance if keep_pinned and existing is not None else None
        override = SigningPlanOverride(
            target=target,
            field_name=field_name if target == "field" else None,
            placement=placement,
            appearance=appearance,
            skip=False,
        )
        self._overrides[key] = override
        self._selected_row = row
        self._rebuild_plan_and_refresh(selected_row=row)

    def _on_row_target_combo_changed(self, combo: QComboBox) -> None:
        if self._updating_table or self._rebuilding_plan:
            return
        if self._plan is None:
            return
        data = combo.currentData()
        if data is None or data == "__choose__":
            return
        try:
            row = int(combo.property("plan_row"))
        except (TypeError, ValueError):
            return
        if row < 0 or row >= len(self._plan.entries):
            return
        self._selected_row = row
        field_name = str(data) if data not in ("", NEW_FIELD_VALUE) else None
        self._apply_selected_row_choice(field_name=field_name)

    def _on_pin_toggled(self, checked: bool) -> None:
        if self._updating_table or self._rebuilding_plan:
            return
        if self._plan is None or not self._plan.entries:
            return
        row = max(0, min(self._selected_row, len(self._plan.entries) - 1))
        entry = self._plan.entries[row]
        key = normalize_pdf_path(entry.input_path)
        existing = self._overrides.get(key)
        if checked:
            if self._controls_source is None:
                self._shared_control_state = self._capture_control_state()
            self._pinned.add(key)
            target = existing.target if existing is not None else "auto"
            field_name = existing.field_name if existing is not None else None
            if existing is None or existing.target == "auto":
                if entry.status == "ready" and entry.target == "field" and entry.field_name:
                    target = "field"
                    field_name = entry.field_name
                elif entry.status == "ready" and entry.target == "new":
                    target = "new"
            try:
                appearance = self._build_selected_appearance()
            except ValueError:
                appearance = entry.appearance or self.default_appearance
            override = SigningPlanOverride(
                target=target,
                field_name=field_name,
                placement=None,
                appearance=appearance,
                skip=existing.skip if existing is not None else False,
            )
            self._overrides[key] = override
        else:
            self._pinned.discard(key)
            if existing is not None:
                override = SigningPlanOverride(
                    target=existing.target,
                    field_name=existing.field_name,
                    placement=None,
                    appearance=None,
                    skip=existing.skip,
                )
                if override.target == "auto" and override.field_name is None and not override.skip:
                    self._overrides.pop(key, None)
                else:
                    self._overrides[key] = override
        self._rebuild_plan_and_refresh(selected_row=row)

    def _on_skip_toggled(self, checked: bool) -> None:
        if self._updating_table or self._rebuilding_plan:
            return
        if self._plan is None or not self._plan.entries:
            return
        row = max(0, min(self._selected_row, len(self._plan.entries) - 1))
        entry = self._plan.entries[row]
        key = normalize_pdf_path(entry.input_path)
        if checked:
            existing = self._overrides.get(key)
            if existing is not None and not (existing.skip or existing.target == "skip"):
                self._skip_saved[key] = existing
            else:
                self._skip_saved.pop(key, None)
            self._overrides[key] = SigningPlanOverride(target="skip", skip=True)
        else:
            saved = self._skip_saved.pop(key, None)
            if saved is not None:
                self._overrides[key] = saved
            else:
                self._overrides.pop(key, None)
        self._rebuild_plan_and_refresh(selected_row=row)

    def _update_plan_summary(self) -> None:
        if not hasattr(self, "plan_outputs_label"):
            return
        if self._plan is None:
            self.plan_outputs_label.setText("")
            self.plan_conflicts_label.setText("")
            return
        outputs = plan_predicted_outputs(self._plan)
        if outputs:
            self.plan_outputs_label.setText(
                _("Predicted outputs: {outputs}").format(
                    outputs=", ".join(path.name for path in outputs)
                )
            )
            self.plan_outputs_label.setToolTip("\n".join(str(path) for path in outputs))
        else:
            self.plan_outputs_label.setText(_("Predicted outputs: none"))
            self.plan_outputs_label.setToolTip("")
        conflicts = plan_output_conflicts(self._plan)
        if conflicts:
            self.plan_conflicts_label.setText(
                _("Output conflicts: {paths}").format(
                    paths=", ".join(path.name for path in conflicts)
                )
            )
            self.plan_conflicts_label.setToolTip("\n".join(str(path) for path in conflicts))
        else:
            self.plan_conflicts_label.setText(_("Output conflicts: none"))
            self.plan_conflicts_label.setToolTip("")

    def _update_sign_button_state(self) -> None:
        if not hasattr(self, "sign_button"):
            return
        if self._plan is None:
            self.sign_button.setEnabled(True)
            self.sign_button.setToolTip("")
            return
        if self._batch_mode:
            blocked_reason = any(entry.status == "needs_choice" for entry in self._plan.entries)
            self.sign_button.setEnabled(not blocked_reason)
            self.sign_button.setToolTip(
                _("Choose a field or skip each file that needs a choice.") if blocked_reason else ""
            )
            return
        blocked_entries = [
            entry
            for entry in self._plan.entries
            if entry.status in ("blocked", "needs_choice", "skipped")
        ]
        self.sign_button.setEnabled(not blocked_entries)
        if blocked_entries:
            self.sign_button.setToolTip(format_plan_status(blocked_entries[0]))
        else:
            self.sign_button.setToolTip("")

    def _update_single_plan_status_label(self) -> None:
        if self._batch_mode or self._initial_plan is None or self._plan is None:
            return
        if not self._plan.entries:
            return
        entry = self._plan.entries[0]
        if entry.status in ("blocked", "needs_choice"):
            self.field_info_label.setText(format_plan_status(entry))
            self.field_info_label.setToolTip("; ".join(entry.blockers))
            self.field_info_label.setVisible(True)
            self._single_status_shown = True
        elif self._single_status_shown:
            if self.get_selected_field() is None:
                self.field_info_label.setText("")
                self.field_info_label.setVisible(False)
                self._single_status_shown = False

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
                138,
                44,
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
        if self._batch_mode and not self._rebuilding_plan:
            self._persist_selected_custom_controls()
            self._rebuild_plan_and_refresh(selected_row=self._selected_row)
            return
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

    def _build_appearance_from_choices(
        self,
        choice: str,
        page: str,
        position_id: str,
        custom: CustomPosition | None,
        replace_field_appearance: bool,
    ) -> SignatureAppearance:
        width_mm, height_mm = self._effective_dimensions(choice)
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
        if appearance.replace_field_appearance != replace_field_appearance:
            appearance = replace(
                appearance,
                replace_field_appearance=replace_field_appearance,
            )
        return appearance

    def _build_selected_appearance(self) -> SignatureAppearance:
        choice = self.get_selected_template_choice()
        page = self._resolve_page_spec()
        position_id = self._get_position_id()
        custom = (
            self._custom_position
            if position_id == CUSTOM_POSITION_ID
            and isinstance(self._custom_position, CustomPosition)
            else None
        )
        replace_checkbox = getattr(self, "replace_appearance_checkbox", None)
        replace_field_appearance = bool(replace_checkbox.isChecked()) if replace_checkbox else False
        return self._build_appearance_from_choices(
            choice,
            page,
            position_id,
            custom,
            replace_field_appearance,
        )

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
        field_info: object = self.get_selected_field()
        if self._batch_mode and self._plan is not None and self._plan.entries:
            row = max(0, min(self._selected_row, len(self._plan.entries) - 1))
            entry = self._plan.entries[row]
            self.preview_panel.set_active_file(entry.input_path)
            if entry.target == "field" and entry.field_name:
                match = next(
                    (
                        item
                        for item in self._fields_for_path(entry.input_path)
                        if item.name == entry.field_name
                    ),
                    None,
                )
                if match is not None:
                    field_info = match
                elif entry.placement is not None:
                    field_info = SignatureFieldInfo(
                        name=entry.field_name,
                        page_index=entry.placement.page_index,
                        rect=entry.placement.rect,
                    )
            elif entry.target == "new" and entry.status == "ready" and entry.placement is not None:
                field_info = SignatureFieldInfo(
                    name=_("New signature field"),
                    page_index=entry.placement.page_index,
                    rect=entry.placement.rect,
                )
            elif entry.status in ("blocked", "skipped", "needs_choice"):
                field_info = None if entry.target != "field" else field_info
        self.preview_panel.set_preview(
            template_id,
            self._resolve_page_spec(),
            bool(choice),
            appearance=appearance,
            custom_position=custom,
            field_info=field_info,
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
        if self._batch_mode and not self._rebuilding_plan:
            self._persist_selected_custom_controls()
            self._rebuild_plan_and_refresh(selected_row=self._selected_row)
            return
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

        pdf_path: Path | None = None
        if self._batch_mode and self._plan is not None and self._plan.entries:
            row = max(0, min(self._selected_row, len(self._plan.entries) - 1))
            pdf_path = self._plan.entries[row].input_path
        if pdf_path is None:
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
        if self._batch_mode and self._selected_row_is_customized():
            file_count = 1
        elif self._batch_mode:
            customized_count = 0
            if self._plan is not None:
                customized_count = sum(
                    1
                    for entry in self._plan.entries
                    if self._is_customized_key(normalize_pdf_path(entry.input_path))
                )
            file_count = max(1, len(self.preview_files) - customized_count)
        else:
            file_count = len(self.preview_files)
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
                file_count=file_count,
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
        if self._batch_mode and not self._rebuilding_plan:
            self._persist_selected_custom_controls()
            self._rebuild_plan_and_refresh(selected_row=self._selected_row)
            return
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
        """Return appearance, template, metadata and optional plan as a result object."""
        metadata = self.get_signature_metadata()
        appearance = self.get_appearance()
        field_name = None if self._batch_mode else self.get_selected_field_name()
        plan: SigningPlan | None = None
        if self._final_plan is not None:
            plan = self._final_plan
        elif self._batch_mode:
            if self.preview_files:
                self._rebuild_plan(metadata=metadata)
                plan = self._plan
        elif self._initial_plan is not None and self.preview_files:
            self._rebuild_plan(metadata=metadata)
            plan = self._plan
        return SignatureOptionsResult(
            appearance=appearance,
            template=self.get_selected_template(),
            metadata=metadata,
            field_name=field_name,
            visible=appearance.visible,
            page=appearance.page,
            pades_expectation=self.pades_expectation,
            plan=plan,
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
        plan: SigningPlan | None = None,
        overrides: Mapping[Path, SigningPlanOverride] | None = None,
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
            plan=plan,
            overrides=overrides,
        )
        if dialog.exec() == QDialog.DialogCode.Accepted:
            return dialog.get_result()
        return None
