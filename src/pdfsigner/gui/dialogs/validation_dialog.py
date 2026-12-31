"""Signature validation results dialog (PySide6)."""

from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.core.validator.validator_types import (
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.gui import icons
from pdfsigner.gui.components import IconLabel, repolish
from pdfsigner.gui.dialogs.certificate_details_dialog import CertificateDetailsDialog
from pdfsigner.gui.dialogs.export_report_dialog import ExportReportDialog
from pdfsigner.gui.widgets.ui_kit import DialogHeader
from pdfsigner.i18n import _


def _format_argentine_compliance(compliance: Any) -> str:
    """Build a readable summary of an ArgentineValidationResult-like object."""
    status = getattr(compliance, "status", None)
    status_text = getattr(status, "value", status)
    if status_text is None:
        status_text = _("Unknown")
    parts = [
        _("Argentine Compliance (Ley 25.506): {}").format(status_text),
    ]

    certifier = getattr(compliance, "certifier", None)
    if certifier is not None:
        certifier_name = getattr(certifier, "name", None) or str(certifier)
        parts.append(_("Certifier: {}").format(certifier_name))

    legal = getattr(compliance, "has_legal_validity", None)
    if legal is not None:
        parts.append(_("Legal validity: {}").format(_("Yes") if legal else _("No")))

    algorithm_compliant = getattr(compliance, "algorithm_compliant", None)
    if algorithm_compliant is not None:
        parts.append(
            _("Algorithm compliant: {}").format(_("Yes") if algorithm_compliant else _("No"))
        )

    issues = getattr(compliance, "issues", None) or []
    if issues:
        parts.append(_("Issues: {}").format("; ".join(str(issue) for issue in issues)))

    return "\n".join(parts)


def _argentine_is_favourable(compliance: Any) -> bool | None:
    legal = getattr(compliance, "has_legal_validity", None)
    if legal is not None:
        return bool(legal)
    status = getattr(compliance, "status", None)
    value = getattr(status, "value", status)
    if value is None:
        return None
    text = str(value).lower()
    if any(token in text for token in ("invalid", "expired", "error", "not_yet_valid")):
        return False
    return True


class ValidationDialog(QDialog):
    """Dialog displaying PDF signature validation results."""

    def __init__(
        self,
        parent: QWidget | None = None,
        result: ValidationResult | None = None,
    ) -> None:
        super().__init__(parent)

        self.validation_result = result
        self._parent = parent
        self.state = "empty"

        self.export_button: QPushButton | None = None
        self.close_button: QPushButton | None = None
        self.signature_cards: list[QFrame] = []
        self.view_certificate_buttons: list[QPushButton] = []
        self.summary_icon: IconLabel | None = None
        self.summary_label: QLabel | None = None
        self.summary_chip: QLabel | None = None
        self.summary_card: QFrame | None = None
        self.unsigned_label: QLabel | None = None
        self.error_label: QLabel | None = None
        self.error_message_label: QLabel | None = None
        self.empty_label: QLabel | None = None
        self.empty_title: QLabel | None = None
        self.empty_icon: IconLabel | None = None
        self.unsigned_icon: IconLabel | None = None
        self.error_icon: IconLabel | None = None
        self.file_label: QLabel | None = None
        self.scroll_area: QScrollArea | None = None
        self.cards_container: QWidget | None = None
        self._export_dialog: ExportReportDialog | None = None
        self._certificate_dialog: CertificateDetailsDialog | None = None

        self.setWindowTitle(_("Signature Validation"))
        self.setModal(True)
        self.resize(700, 580)
        self.setMinimumSize(580, 440)

        self._root_layout = QVBoxLayout(self)
        self._root_layout.setContentsMargins(22, 20, 22, 16)
        self._root_layout.setSpacing(14)

        if result is not None and getattr(result, "file_path", None):
            subtitle = str(result.file_path.name)
        else:
            subtitle = _("Inspect signature status and certification details.")
        self.header = DialogHeader(_("Signature validation"), subtitle, self)
        self._root_layout.addWidget(self.header)

        self._content_layout = QVBoxLayout()
        self._content_layout.setContentsMargins(0, 0, 0, 0)
        self._content_layout.setSpacing(12)
        self._root_layout.addLayout(self._content_layout, 1)

        if result is None:
            self._show_empty(self._content_layout)
        elif result.error:
            self._show_error(self._content_layout, result)
        elif not result.is_signed:
            self._show_not_signed(self._content_layout)
        else:
            self._show_signatures(self._content_layout, result)

        footer = QFrame(self)
        footer.setObjectName("dialogFooter")
        buttons = QHBoxLayout(footer)
        buttons.setContentsMargins(0, 12, 0, 0)
        buttons.setSpacing(8)
        buttons.addStretch(1)

        if result is not None and result.is_signed and not result.error:
            export_button = QPushButton(_("Export Report"), footer)
            export_button.setObjectName("primaryButton")
            export_button.setAccessibleName(_("Export Report"))
            icons.apply_icon(export_button, "download", tone="on_accent", size=16)
            export_button.clicked.connect(self._on_export_clicked)
            self.export_button = export_button
            buttons.addWidget(export_button)

        close_button = QPushButton(_("Close"), footer)
        close_button.setObjectName("closeButton")
        close_button.setAccessibleName(_("Close"))
        close_button.clicked.connect(self.accept)
        self.close_button = close_button
        buttons.addWidget(close_button)

        self._root_layout.addWidget(footer)

    # ------------------------------------------------------------------
    # Content builders
    # ------------------------------------------------------------------
    def _make_state_card(self) -> tuple[QFrame, QVBoxLayout]:
        card = QFrame(self)
        card.setObjectName("summaryCard")
        card.setProperty("status", "neutral")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(28, 28, 28, 28)
        card_layout.setSpacing(12)
        repolish(card)
        return card, card_layout

    def _show_empty(self, content: QVBoxLayout) -> None:
        self.state = "empty"
        content.addStretch(1)

        card, card_layout = self._make_state_card()

        icon = IconLabel(
            "info",
            "accent",
            24,
            card,
            accessible_name=_("Not validated yet"),
        )
        icon.setObjectName("validationSummaryIcon")
        icon.setFixedSize(48, 48)
        self.empty_icon = icon
        card_layout.addWidget(icon, 0, Qt.AlignmentFlag.AlignHCenter)

        title = QLabel(_("Not validated yet"), card)
        title.setObjectName("sectionTitle")
        title.setWordWrap(True)
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_title = title
        card_layout.addWidget(title)

        label = QLabel(
            _("Validate a PDF document to inspect its signatures and certificate details."),
            card,
        )
        label.setObjectName("muted")
        label.setWordWrap(True)
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.empty_label = label
        card_layout.addWidget(label)

        content.addWidget(card)
        content.addStretch(1)

    def _show_error(
        self,
        content: QVBoxLayout,
        result: ValidationResult | None,
    ) -> None:
        self.state = "error"
        content.addStretch(1)

        card, card_layout = self._make_state_card()
        card.setProperty("status", "invalid")
        repolish(card)

        icon = IconLabel(
            "alert-triangle",
            "error",
            24,
            card,
            accessible_name=_("Validation error"),
        )
        icon.setObjectName("validationSummaryIcon")
        icon.setFixedSize(48, 48)
        self.error_icon = icon
        card_layout.addWidget(icon, 0, Qt.AlignmentFlag.AlignHCenter)

        error_msg = result.error if result is not None and result.error else _("Unknown error")
        label = QLabel(_("Error validating document: {}").format(error_msg), card)
        label.setObjectName("errorText")
        label.setWordWrap(True)
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.error_label = label
        self.error_message_label = label
        card_layout.addWidget(label)

        content.addWidget(card)
        content.addStretch(1)

    def _show_not_signed(self, content: QVBoxLayout) -> None:
        self.state = "unsigned"
        content.addStretch(1)

        card, card_layout = self._make_state_card()

        icon = IconLabel(
            "document",
            "muted",
            24,
            card,
            accessible_name=_("Unsigned document"),
        )
        icon.setObjectName("validationSummaryIcon")
        icon.setFixedSize(48, 48)
        self.unsigned_icon = icon
        card_layout.addWidget(icon, 0, Qt.AlignmentFlag.AlignHCenter)

        label = QLabel(_("This document has no digital signatures."), card)
        label.setObjectName("sectionTitle")
        label.setWordWrap(True)
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.unsigned_label = label
        card_layout.addWidget(label)

        hint = QLabel(
            _("Sign the document to create a verifiable digital signature."),
            card,
        )
        hint.setObjectName("muted")
        hint.setWordWrap(True)
        hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        card_layout.addWidget(hint)

        content.addWidget(card)
        content.addStretch(1)

    def _show_signatures(
        self,
        content: QVBoxLayout,
        result: ValidationResult,
    ) -> None:
        self.state = "signatures"

        if result.all_valid:
            icon_name = "check"
            icon_tone = "success"
            status_text = _("All signatures are valid ({})").format(result.signature_count)
            status_property = "valid"
            chip_text = _("Valid")
            chip_status = "signed"
        else:
            icon_name = "alert-triangle"
            icon_tone = "warning"
            valid_count = sum(1 for sig in result.signatures if sig.status == SignatureStatus.VALID)
            status_text = _("{}/{} valid signatures").format(valid_count, result.signature_count)
            status_property = "warning"
            chip_text = _("Needs review")
            chip_status = "warning"

        banner = QFrame(self)
        banner.setObjectName("summaryCard")
        banner.setProperty("status", status_property)
        repolish(banner)
        banner_layout = QHBoxLayout(banner)
        banner_layout.setContentsMargins(16, 14, 16, 14)
        banner_layout.setSpacing(12)
        self.summary_card = banner

        icon = IconLabel(
            icon_name,
            icon_tone,
            24,
            banner,
            accessible_name=status_text,
        )
        icon.setObjectName("validationSummaryIcon")
        icon.setFixedSize(46, 46)
        icon.setProperty("status", status_property)
        repolish(icon)
        self.summary_icon = icon
        banner_layout.addWidget(icon)

        status_label = QLabel(status_text, banner)
        status_label.setObjectName("sectionTitle")
        status_label.setProperty("status", status_property)
        status_label.setWordWrap(True)
        self.summary_label = status_label
        banner_layout.addWidget(status_label, 1)

        self.summary_chip = QLabel(chip_text, banner)
        self.summary_chip.setObjectName("statusBadge")
        self.summary_chip.setProperty("status", chip_status)
        self.summary_chip.setAlignment(Qt.AlignmentFlag.AlignCenter)
        banner_layout.addWidget(self.summary_chip, 0, Qt.AlignmentFlag.AlignVCenter)

        content.addWidget(banner)

        scroll = QScrollArea(self)
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.scroll_area = scroll

        container = QWidget()
        container_layout = QVBoxLayout(container)
        container_layout.setContentsMargins(0, 0, 0, 0)
        container_layout.setSpacing(10)

        for sig in result.signatures:
            card = self._create_signature_card(sig)
            self.signature_cards.append(card)
            container_layout.addWidget(card)
        container_layout.addStretch(1)

        scroll.setWidget(container)
        self.cards_container = container
        content.addWidget(scroll, 1)

        file_label = QLabel(_("File: {}").format(result.file_path.name), self)
        file_label.setObjectName("muted")
        file_label.setWordWrap(True)
        file_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.file_label = file_label
        content.addWidget(file_label)

    def _create_signature_card(self, sig: SignatureInfo) -> QFrame:
        card = QFrame(self)
        card.setObjectName("signatureCard")
        card.setFrameShape(QFrame.Shape.NoFrame)
        status_value = getattr(sig.status, "value", "unknown")
        card.setProperty("status", status_value)
        repolish(card)

        main_layout = QVBoxLayout(card)
        main_layout.setContentsMargins(16, 14, 16, 14)
        main_layout.setSpacing(8)

        header = QHBoxLayout()
        header.setSpacing(10)

        if sig.status == SignatureStatus.VALID:
            icon_name, icon_tone, status_prop = "check", "success", "valid"
            icon_accessible = _("Valid signature")
        elif sig.status == SignatureStatus.INVALID:
            icon_name, icon_tone, status_prop = "x", "error", "invalid"
            icon_accessible = _("Invalid signature")
        else:
            icon_name = "help" if sig.status == SignatureStatus.UNKNOWN else "alert-triangle"
            icon_tone, status_prop = "warning", "unknown"
            icon_accessible = _("Unknown signature status")

        status_icon = IconLabel(
            icon_name,
            icon_tone,
            16,
            card,
            accessible_name=icon_accessible,
        )
        status_icon.setObjectName("signatureStatusIcon")
        status_icon.setProperty("status", status_prop)
        status_icon.setProperty("signatureStatus", status_prop)
        status_icon.setFixedSize(28, 28)
        repolish(status_icon)
        header.addWidget(status_icon, 0, Qt.AlignmentFlag.AlignVCenter)

        name_label = QLabel(sig.signer_name or _("Unknown signer"), card)
        name_label.setObjectName("sectionTitle")
        name_label.setWordWrap(True)
        bold_font = name_label.font()
        bold_font.setBold(True)
        name_label.setFont(bold_font)
        header.addWidget(name_label, 1)

        if sig.is_timestamp_valid and sig.signing_time:
            time_label = QLabel(sig.signing_time.strftime("%d/%m/%Y %H:%M"), card)
            time_label.setObjectName("muted")
            header.addWidget(time_label, 0, Qt.AlignmentFlag.AlignTop)

        main_layout.addLayout(header)

        details_layout = QVBoxLayout()
        details_layout.setContentsMargins(36, 0, 0, 0)
        details_layout.setSpacing(4)

        status_label = QLabel(sig.status_message or "", card)
        status_label.setWordWrap(True)
        status_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        status_label.setProperty("status", status_prop)
        if sig.status == SignatureStatus.INVALID:
            status_label.setObjectName("errorText")
        elif sig.status in (SignatureStatus.UNKNOWN, SignatureStatus.INDETERMINATE):
            status_label.setObjectName("caption")
        details_layout.addWidget(status_label)

        issuer_label = QLabel(_("Issuer: {}").format(sig.certificate_issuer or _("Unknown")), card)
        issuer_label.setObjectName("muted")
        issuer_label.setWordWrap(True)
        issuer_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details_layout.addWidget(issuer_label)

        coverage = (
            _("Covers entire document")
            if sig.covers_whole_document
            else _("Covers partial revision")
        )
        coverage_label = QLabel(coverage, card)
        coverage_label.setObjectName("muted")
        coverage_label.setWordWrap(True)
        details_layout.addWidget(coverage_label)

        ltv_info = sig.ltv_info
        if ltv_info is not None:
            pades_level = ltv_info.pades_level
            if pades_level is not None and pades_level != PAdESLevel.UNKNOWN:
                level_name = getattr(pades_level, "name", str(pades_level))
                display = f"PAdES {str(level_name).replace('_', '-')}"
                pades_label = QLabel(display, card)
                pades_label.setObjectName("modeBadge")
                pades_label.setToolTip(_("PAdES compliance level"))
                details_layout.addWidget(pades_label, 0, Qt.AlignmentFlag.AlignLeft)

        if sig.revocation_status:
            rev_status = sig.revocation_status
            rev_text = sig.revocation_message or rev_status
            rev_icon_name, rev_tone = {
                "valid": ("check", "success"),
                "revoked": ("x", "error"),
                "error": ("alert-triangle", "warning"),
            }.get(rev_status, ("help", "warning"))
            rev_prop = {
                "valid": "valid",
                "revoked": "invalid",
                "error": "warning",
            }.get(rev_status, "unknown")

            revocation_row = QHBoxLayout()
            revocation_row.setContentsMargins(0, 0, 0, 0)
            revocation_row.setSpacing(6)

            rev_icon = IconLabel(
                rev_icon_name,
                rev_tone,
                14,
                card,
                accessible_name=_("Revocation status: {}").format(rev_text),
            )
            revocation_row.addWidget(rev_icon, 0, Qt.AlignmentFlag.AlignVCenter)

            revocation_label = QLabel(
                _("Revocation Status: {}").format(rev_text),
                card,
            )
            revocation_label.setObjectName("revocationStatus")
            revocation_label.setProperty("revocationStatus", rev_status)
            revocation_label.setProperty("status", rev_prop)
            revocation_label.setWordWrap(True)
            revocation_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            revocation_row.addWidget(revocation_label, 1)
            details_layout.addLayout(revocation_row)

        if sig.eidas_level:
            eidas_label = QLabel(_("eIDAS Level: {}").format(sig.eidas_level), card)
            eidas_label.setObjectName("muted")
            eidas_label.setWordWrap(True)
            details_layout.addWidget(eidas_label)

        if sig.eidas_tsp_name:
            tsp_label = QLabel(_("eIDAS TSP: {}").format(sig.eidas_tsp_name), card)
            tsp_label.setObjectName("muted")
            tsp_label.setWordWrap(True)
            details_layout.addWidget(tsp_label)

        if sig.argentine_compliance_result is not None:
            summary = _format_argentine_compliance(sig.argentine_compliance_result)
            argentine_label = QLabel(summary, card)
            argentine_label.setObjectName("argentineCompliance")
            argentine_label.setWordWrap(True)
            argentine_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            favourable = _argentine_is_favourable(sig.argentine_compliance_result)
            if favourable is False:
                argentine_label.setProperty("status", "invalid")
            elif favourable is True:
                argentine_label.setProperty("status", "valid")
            else:
                argentine_label.setProperty("status", "unknown")
            details_layout.addWidget(argentine_label)

        main_layout.addLayout(details_layout)

        if sig.certificate_bytes:
            button_row = QHBoxLayout()
            button_row.setContentsMargins(36, 0, 0, 0)
            view_button = QPushButton(_("View Certificate"), card)
            view_button.setObjectName("viewCertificateButton")
            view_button.setAccessibleName(
                _("View certificate for {}").format(sig.signer_name or _("Unknown signer"))
            )
            view_button.setAutoDefault(False)
            icons.apply_icon(view_button, "shield", tone="ink", size=16)
            view_button.clicked.connect(
                lambda _checked=False, info=sig: self._show_certificate_details(info)
            )
            self.view_certificate_buttons.append(view_button)
            button_row.addWidget(view_button)
            button_row.addStretch(1)
            main_layout.addLayout(button_row)

        return card

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def _show_certificate_details(self, sig_info: SignatureInfo) -> None:
        if not sig_info.certificate_bytes:
            return
        dialog = CertificateDetailsDialog(self, cert_bytes=sig_info.certificate_bytes)
        self._certificate_dialog = dialog
        dialog.show()

    def _on_export_clicked(self) -> None:
        if self.validation_result is None:
            return
        dialog = ExportReportDialog(self, validation_result=self.validation_result)
        self._export_dialog = dialog
        dialog.show()


def show_validation_result(
    parent: QWidget | None = None,
    result: ValidationResult | None = None,
) -> int:
    """Create and show the validation dialog modally."""
    dialog = ValidationDialog(parent=parent, result=result)
    return dialog.exec()


# Convenience alias kept from the GTK implementation.
ValidationResultDialog = ValidationDialog
