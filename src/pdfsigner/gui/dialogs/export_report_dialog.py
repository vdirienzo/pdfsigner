"""Export validation report dialog (PySide6)."""

from __future__ import annotations

from pathlib import Path

from loguru import logger
from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPushButton,
    QStackedWidget,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.core.reports.report_generator import (
    ReportOptions,
    ValidationReportGenerator,
)
from pdfsigner.core.types.report_format import ReportFormat
from pdfsigner.core.validator.validator_types import ValidationResult
from pdfsigner.gui import icons
from pdfsigner.gui.components import IconLabel, repolish
from pdfsigner.gui.widgets.ui_kit import DialogHeader
from pdfsigner.i18n import _

_FORMAT_ORDER: tuple[ReportFormat, ...] = (
    ReportFormat.PDF,
    ReportFormat.CSV,
    ReportFormat.JSON,
)

_FORMAT_EXTENSIONS: dict[ReportFormat, str] = {
    ReportFormat.PDF: "pdf",
    ReportFormat.CSV: "csv",
    ReportFormat.JSON: "json",
}


def _file_filter(fmt: ReportFormat) -> str:
    if fmt == ReportFormat.CSV:
        return _("CSV Spreadsheet (*.csv)")
    if fmt == ReportFormat.JSON:
        return _("JSON Data (*.json)")
    return _("PDF Report (*.pdf)")


class ExportReportDialog(QDialog):
    """Dialog for exporting a validation result as PDF, CSV or JSON."""

    def __init__(
        self,
        parent: QWidget | None = None,
        validation_result: ValidationResult | None = None,
    ) -> None:
        super().__init__(parent)

        self._validation_result = validation_result
        self._export_success = False
        self._cancelled = False
        self._success_path: Path | None = None

        self.setWindowTitle(_("Export Validation Report"))
        self.setModal(True)
        self.resize(560, 490)
        self.setMinimumWidth(480)

        self._build_ui()

    # ------------------------------------------------------------------
    # UI
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(22, 20, 22, 16)
        root.setSpacing(12)

        self.stack = QStackedWidget(self)
        self._stack = self.stack
        self._form_page = self._build_form_page()
        self._success_page = self._build_success_page()
        self.stack.addWidget(self._form_page)
        self.stack.addWidget(self._success_page)
        self.stack.setCurrentWidget(self._form_page)
        root.addWidget(self.stack, 1)

    def _build_form_page(self) -> QWidget:
        page = QWidget(self)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        self.header = DialogHeader(
            _("Export validation report"),
            _("Choose a format and where to save the validation results."),
            page,
        )
        layout.addWidget(self.header)

        form_group = QGroupBox(_("Export Options"), page)
        form_group.setObjectName("exportOptionsGroup")
        form_layout = QFormLayout(form_group)
        form_layout.setContentsMargins(16, 18, 16, 14)
        form_layout.setHorizontalSpacing(16)
        form_layout.setVerticalSpacing(12)

        format_label = QLabel(_("Format"), form_group)
        format_label.setObjectName("fieldLabel")
        self.format_label = format_label
        self.format_combo = QComboBox(form_group)
        self.format_combo.setObjectName("formatCombo")
        self.format_combo.addItem(_("PDF Report"))
        self.format_combo.addItem(_("CSV Spreadsheet"))
        self.format_combo.addItem(_("JSON Data"))
        self.format_combo.setCurrentIndex(0)
        self.format_combo.setAccessibleName(_("Report format"))
        format_label.setBuddy(self.format_combo)
        self._format_combo = self.format_combo
        form_layout.addRow(format_label, self.format_combo)

        output_label = QLabel(_("Output File"), form_group)
        output_label.setObjectName("fieldLabel")
        self.output_label = output_label
        path_container = QWidget(form_group)
        path_layout = QHBoxLayout(path_container)
        path_layout.setContentsMargins(0, 0, 0, 0)
        path_layout.setSpacing(8)
        self.path_edit = QLineEdit(path_container)
        self.path_edit.setObjectName("outputPathEdit")
        self.path_edit.setPlaceholderText(_("Select output file location"))
        self.path_edit.setAccessibleName(_("Output file location"))
        output_label.setBuddy(self.path_edit)
        self._path_edit = self.path_edit
        path_layout.addWidget(self.path_edit, 1)
        self.browse_button = QPushButton(_("Browse..."), path_container)
        self.browse_button.setObjectName("browseButton")
        self.browse_button.setProperty("variant", "ghost")
        self.browse_button.setAccessibleName(_("Browse output file"))
        self.browse_button.setAutoDefault(False)
        icons.apply_icon(self.browse_button, "folder-open", tone="ink", size=16)
        self.browse_button.clicked.connect(self._on_browse_clicked)
        repolish(self.browse_button)
        self._browse_button = self.browse_button
        path_layout.addWidget(self.browse_button)
        form_layout.addRow(output_label, path_container)

        layout.addWidget(form_group)

        options_group = QGroupBox(_("Report Options"), page)
        options_group.setObjectName("reportOptionsGroup")
        options_layout = QVBoxLayout(options_group)
        options_layout.setContentsMargins(16, 18, 16, 14)
        options_layout.setSpacing(10)

        self.include_summary_checkbox = QCheckBox(_("Include Summary"), options_group)
        self.include_summary_checkbox.setObjectName("includeSummaryCheck")
        self.include_summary_checkbox.setToolTip(_("Overall statistics and counts"))
        self.include_summary_checkbox.setChecked(True)
        options_layout.addWidget(self.include_summary_checkbox)

        self.include_details_checkbox = QCheckBox(_("Include File Details"), options_group)
        self.include_details_checkbox.setObjectName("includeDetailsCheck")
        self.include_details_checkbox.setToolTip(_("Per-file validation results"))
        self.include_details_checkbox.setChecked(True)
        options_layout.addWidget(self.include_details_checkbox)

        self.include_certificate_checkbox = QCheckBox(
            _("Include Certificate Information"), options_group
        )
        self.include_certificate_checkbox.setObjectName("includeCertificateCheck")
        self.include_certificate_checkbox.setToolTip(_("Detailed certificate data"))
        self.include_certificate_checkbox.setChecked(True)
        options_layout.addWidget(self.include_certificate_checkbox)

        layout.addWidget(options_group)

        self.error_label = QLabel("", page)
        self.error_label.setObjectName("errorText")
        self.error_label.setWordWrap(True)
        self.error_label.setVisible(False)
        self._error_label = self.error_label
        layout.addWidget(self.error_label)

        layout.addStretch(1)

        footer = QFrame(page)
        footer.setObjectName("dialogFooter")
        buttons = QHBoxLayout(footer)
        buttons.setContentsMargins(0, 12, 0, 0)
        buttons.setSpacing(8)
        buttons.addStretch(1)
        self.cancel_button = QPushButton(_("Cancel"), footer)
        self.cancel_button.setObjectName("cancelButton")
        self.cancel_button.setProperty("variant", "ghost")
        self.cancel_button.setAccessibleName(_("Cancel"))
        icons.apply_icon(self.cancel_button, "x", tone="ink", size=16)
        self.cancel_button.clicked.connect(self._on_cancel_clicked)
        repolish(self.cancel_button)
        buttons.addWidget(self.cancel_button)

        self.export_button = QPushButton(_("Export"), footer)
        self.export_button.setObjectName("primaryButton")
        self.export_button.setAccessibleName(_("Export"))
        self.export_button.setDefault(True)
        icons.apply_icon(self.export_button, "download", tone="on_accent", size=16)
        self.export_button.clicked.connect(self._on_export_clicked)
        self._export_button = self.export_button
        buttons.addWidget(self.export_button)
        layout.addWidget(footer)

        return page

    def _build_success_page(self) -> QWidget:
        page = QWidget(self)
        layout = QVBoxLayout(page)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(0)
        layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        card = QFrame(page)
        card.setObjectName("cardSurface")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(28, 28, 28, 24)
        card_layout.setSpacing(12)
        card_layout.setAlignment(Qt.AlignmentFlag.AlignCenter)

        icon = IconLabel(
            "check",
            "success",
            32,
            card,
            accessible_name=_("Export successful"),
        )
        icon.setObjectName("validationSummaryIcon")
        icon.setProperty("status", "valid")
        icon.setFixedSize(64, 64)
        repolish(icon)
        self.success_icon = icon
        card_layout.addWidget(icon, 0, Qt.AlignmentFlag.AlignHCenter)

        self.result_title = QLabel(_("Export Successful"), card)
        self.result_title.setObjectName("dialogTitle")
        self.result_title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        card_layout.addWidget(self.result_title)

        self.result_message = QLabel("", card)
        self.result_message.setObjectName("muted")
        self.result_message.setWordWrap(True)
        self.result_message.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.result_message.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        card_layout.addWidget(self.result_message)

        buttons = QHBoxLayout()
        buttons.setSpacing(8)
        buttons.addStretch(1)

        self.open_file_button = QPushButton(_("Open File"), card)
        self.open_file_button.setObjectName("primaryButton")
        self.open_file_button.setAccessibleName(_("Open exported report"))
        icons.apply_icon(self.open_file_button, "document-check", tone="on_accent", size=16)
        self.open_file_button.clicked.connect(self._on_open_file_clicked)
        self.open_button = self.open_file_button
        buttons.addWidget(self.open_file_button)

        self.show_folder_button = QPushButton(_("Show in Folder"), card)
        self.show_folder_button.setObjectName("folderButton")
        self.show_folder_button.setProperty("variant", "ghost")
        self.show_folder_button.setAccessibleName(_("Show report in folder"))
        icons.apply_icon(self.show_folder_button, "folder-open", tone="ink", size=16)
        self.show_folder_button.clicked.connect(self._on_show_folder_clicked)
        repolish(self.show_folder_button)
        self.folder_button = self.show_folder_button
        buttons.addWidget(self.show_folder_button)

        self.close_button = QPushButton(_("Close"), card)
        self.close_button.setObjectName("closeButton")
        self.close_button.setAccessibleName(_("Close"))
        icons.apply_icon(self.close_button, "x", tone="ink", size=16)
        self.close_button.clicked.connect(self.accept)
        buttons.addWidget(self.close_button)

        buttons.addStretch(1)
        card_layout.addLayout(buttons)
        layout.addWidget(card)
        return page

    # ------------------------------------------------------------------
    # State helpers
    # ------------------------------------------------------------------
    def _show_error(self, message: str) -> None:
        if message:
            self.error_label.setText(message)
            self.error_label.setVisible(True)
        else:
            self.error_label.clear()
            self.error_label.setVisible(False)

    def _show_success(self, path: Path) -> None:
        self._show_error("")
        self._success_path = path
        self.result_message.setText(_("Report saved to:\n{}").format(path))
        self._form_page.setEnabled(False)
        self.export_button.setEnabled(False)
        self.stack.setCurrentWidget(self._success_page)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    def get_format(self) -> ReportFormat:
        """Return the currently selected report format."""
        index = self.format_combo.currentIndex()
        if 0 <= index < len(_FORMAT_ORDER):
            return _FORMAT_ORDER[index]
        return ReportFormat.PDF

    def set_format(self, report_format: ReportFormat) -> None:
        """Select a report format programmatically."""
        try:
            self.format_combo.setCurrentIndex(_FORMAT_ORDER.index(report_format))
        except ValueError:
            self.format_combo.setCurrentIndex(0)

    def get_output_path(self) -> Path | None:
        """Return the configured output path, or None when empty."""
        text = self.path_edit.text().strip()
        if not text:
            return None
        return Path(text)

    def set_output_path(self, path: Path | str) -> None:
        """Set the output file path in the line edit."""
        self.path_edit.setText(str(path))
        self._show_error("")

    def was_successful(self) -> bool:
        """Return True if the report was exported successfully."""
        return self._export_success

    def was_cancelled(self) -> bool:
        """Return True if the dialog was cancelled without a successful export."""
        return self._cancelled

    def export(self) -> bool:
        """Generate and write the report. Returns True on success."""
        if self._export_success:
            return True

        self._show_error("")

        if self._validation_result is None:
            self._show_error(_("No validation result to export"))
            return False

        output_path = self.get_output_path()
        if output_path is None:
            self._show_error(_("Please select output file location"))
            return False

        try:
            options = ReportOptions(
                include_summary=self.include_summary_checkbox.isChecked(),
                include_details=self.include_details_checkbox.isChecked(),
                include_certificate_info=self.include_certificate_checkbox.isChecked(),
                title=_("PDF Validation Report"),
            )
            generator = ValidationReportGenerator(options)
            report_data = generator.generate(
                results=[self._validation_result],
                format=self.get_format(),
            )

            if not output_path.parent.exists():
                output_path.parent.mkdir(parents=True, exist_ok=True)

            if isinstance(report_data, bytes):
                output_path.write_bytes(report_data)
            else:
                output_path.write_text(report_data, encoding="utf-8")
        except Exception as exc:  # noqa: BLE001 - report export boundary
            logger.error(f"Export failed: {exc}")
            self._show_error(_("Export failed: {}").format(exc))
            return False

        logger.info(f"Report exported to: {output_path}")
        self._export_success = True
        self._cancelled = False
        self._show_success(output_path)
        return True

    # ------------------------------------------------------------------
    # Slots
    # ------------------------------------------------------------------
    def _on_browse_clicked(self) -> None:
        report_format = self.get_format()
        extension = _FORMAT_EXTENSIONS.get(report_format, "pdf")
        current = self.path_edit.text().strip()
        start = current if current else f"validation_report.{extension}"
        selected, _selected_filter = QFileDialog.getSaveFileName(
            self,
            _("Save Report As"),
            start,
            _file_filter(report_format),
        )
        if selected:
            self.set_output_path(selected)

    def _on_export_clicked(self) -> None:
        self.export()

    def _on_cancel_clicked(self) -> None:
        self.reject()

    def _on_open_file_clicked(self) -> None:
        if self._success_path is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._success_path)))

    def _on_show_folder_clicked(self) -> None:
        if self._success_path is not None:
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(self._success_path.parent)))

    def reject(self) -> None:
        if not self._export_success:
            self._cancelled = True
        super().reject()
