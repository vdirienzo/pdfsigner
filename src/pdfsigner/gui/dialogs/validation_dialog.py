"""Signature validation results dialog (PySide6)."""

from __future__ import annotations

import hashlib
from pathlib import Path
from typing import Any

from loguru import logger
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMessageBox,
    QPushButton,
    QScrollArea,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.core.certificate.trust_actions import (
    default_trust_store,
    issuer_candidate_for_signature,
)
from pdfsigner.core.certificate.trust_store import TrustStore
from pdfsigner.core.reports.verification_receipt import build_verification_receipt
from pdfsigner.core.validator.validator_types import (
    DocumentTimestampValidation,
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.gui import icons
from pdfsigner.gui.components import IconLabel, repolish
from pdfsigner.gui.dialogs.certificate_details_dialog import CertificateDetailsDialog
from pdfsigner.gui.dialogs.export_report_dialog import ExportReportDialog
from pdfsigner.gui.dialogs.trust_issuer_dialog import TrustIssuerDialog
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


def _status_display(status: SignatureStatus) -> tuple[str, str, str, str]:
    """Map a signature status to (label, icon, tone, style property)."""
    mapping = {
        SignatureStatus.VALID: (_("Valid & trusted"), "check", "success", "valid"),
        SignatureStatus.INTACT_UNTRUSTED: (
            _("Intact, untrusted signer"),
            "alert-triangle",
            "warning",
            "warning",
        ),
        SignatureStatus.REVOKED: (_("Revoked"), "x", "error", "invalid"),
        SignatureStatus.EXPIRED: (_("Expired"), "alert-triangle", "warning", "warning"),
        SignatureStatus.INVALID: (_("Modified or invalid"), "x", "error", "invalid"),
        SignatureStatus.INDETERMINATE: (
            _("Validation indeterminate"),
            "alert-triangle",
            "warning",
            "warning",
        ),
        SignatureStatus.UNKNOWN: (
            _("Unknown signature status"),
            "help",
            "warning",
            "unknown",
        ),
    }
    return mapping.get(
        status,
        (_("Unknown signature status"), "help", "warning", "unknown"),
    )


def signature_status_label(status: SignatureStatus) -> str:
    """Return the localized user-facing label for a signature status."""
    return _status_display(status)[0]


def _document_timestamp_status_display(status: SignatureStatus) -> tuple[str, str, str, str]:
    """Map a document timestamp status to timestamp/TSA-specific wording."""
    mapping = {
        SignatureStatus.VALID: (
            _("Valid & trusted timestamp"),
            "check",
            "success",
            "valid",
        ),
        SignatureStatus.INTACT_UNTRUSTED: (
            _("Intact, untrusted timestamp"),
            "alert-triangle",
            "warning",
            "warning",
        ),
        SignatureStatus.REVOKED: (_("Timestamp revoked"), "x", "error", "invalid"),
        SignatureStatus.EXPIRED: (
            _("Timestamp expired"),
            "alert-triangle",
            "warning",
            "warning",
        ),
        SignatureStatus.INVALID: (
            _("Modified or invalid timestamp"),
            "x",
            "error",
            "invalid",
        ),
        SignatureStatus.INDETERMINATE: (
            _("Timestamp validation indeterminate"),
            "alert-triangle",
            "warning",
            "warning",
        ),
        SignatureStatus.UNKNOWN: (
            _("Unknown timestamp status"),
            "help",
            "warning",
            "unknown",
        ),
    }
    return mapping.get(
        status,
        (_("Unknown timestamp status"), "help", "warning", "unknown"),
    )


def document_timestamp_status_label(status: SignatureStatus) -> str:
    """Return the localized user-facing label for a document timestamp status."""
    return _document_timestamp_status_display(status)[0]


def _format_sha256_fingerprint(data: bytes) -> str:
    digest = hashlib.sha256(data).hexdigest().upper()
    return ":".join(digest[index : index + 2] for index in range(0, len(digest), 2))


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

    trust_updated = Signal(object)
    receipt_saved = Signal(str)

    def __init__(
        self,
        parent: QWidget | None = None,
        result: ValidationResult | None = None,
        trust_store: TrustStore | None = None,
        password: str | None = None,
    ) -> None:
        super().__init__(parent)

        self.validation_result = result
        self._parent = parent
        self._trust_store = trust_store
        self._validation_password = password
        self.state = "empty"

        self.export_button: QPushButton | None = None
        self.receipt_button: QPushButton | None = None
        self.last_saved_receipt: Path | None = None
        self.close_button: QPushButton | None = None
        self.signature_cards: list[QFrame] = []
        self.document_timestamp_cards: list[QFrame] = []
        self.view_certificate_buttons: list[QPushButton] = []
        self.trust_issuer_buttons: list[QPushButton] = []
        self._trust_issuer_dialog: TrustIssuerDialog | None = None
        self.last_trusted_certificate: object | None = None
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
        self.encrypted_label: QLabel | None = None
        self.encrypted_title: QLabel | None = None
        self.encryption_badge: QLabel | None = None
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

        footer = QFrame(self)
        footer.setObjectName("dialogFooter")
        buttons = QHBoxLayout(footer)
        buttons.setContentsMargins(0, 12, 0, 0)
        buttons.setSpacing(8)
        buttons.addStretch(1)
        self.footer = footer
        self._footer_buttons = buttons

        close_button = QPushButton(_("Close"), footer)
        close_button.setObjectName("closeButton")
        close_button.setAccessibleName(_("Close"))
        close_button.clicked.connect(self.accept)
        self.close_button = close_button
        buttons.addWidget(close_button)
        self._root_layout.addWidget(footer)

        self._update_export_button(result)
        self._update_receipt_button(result)
        self._render_result(result)

    # ------------------------------------------------------------------
    # Result rendering / refresh
    # ------------------------------------------------------------------
    def _clear_content(self) -> None:
        while self._content_layout.count():
            item = self._content_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.hide()
                widget.setParent(None)
                widget.deleteLater()
        self.signature_cards.clear()
        self.document_timestamp_cards.clear()
        self.view_certificate_buttons.clear()
        self.trust_issuer_buttons.clear()
        self.summary_icon = None
        self.summary_label = None
        self.summary_chip = None
        self.summary_card = None
        self.unsigned_label = None
        self.error_label = None
        self.error_message_label = None
        self.empty_label = None
        self.empty_title = None
        self.empty_icon = None
        self.unsigned_icon = None
        self.error_icon = None
        self.encrypted_label = None
        self.encrypted_title = None
        self.encryption_badge = None
        self.file_label = None
        self.scroll_area = None
        self.cards_container = None

    def _update_header_subtitle(self, result: ValidationResult | None) -> None:
        if result is not None and getattr(result, "file_path", None):
            subtitle = str(result.file_path.name)
        else:
            subtitle = _("Inspect signature status and certification details.")
        self.header.subtitle_label.setText(subtitle)

    def _render_result(self, result: ValidationResult | None) -> None:
        self.validation_result = result
        self._clear_content()
        self._update_header_subtitle(result)
        if result is None:
            self._show_empty(self._content_layout)
        elif result.error:
            if getattr(result, "error_code", None) in (
                "password_required",
                "password_incorrect",
            ):
                self._show_encrypted(self._content_layout, result)
            else:
                self._show_error(self._content_layout, result)
        elif not result.is_signed:
            self._show_not_signed(self._content_layout, result)
        else:
            self._show_signatures(self._content_layout, result)

    def _update_export_button(self, result: ValidationResult | None) -> None:
        should_show = result is not None and result.is_signed and not result.error
        if should_show and self.export_button is None:
            export_button = QPushButton(_("Export Report"), self.footer)
            export_button.setObjectName("primaryButton")
            export_button.setAccessibleName(_("Export Report"))
            icons.apply_icon(export_button, "download", tone="on_accent", size=16)
            export_button.clicked.connect(self._on_export_clicked)
            self.export_button = export_button
            close_index = self._footer_buttons.indexOf(self.close_button)
            self._footer_buttons.insertWidget(
                max(0, close_index) if close_index >= 0 else 0, export_button
            )
        elif self.export_button is not None:
            self.export_button.setVisible(should_show)

    def update_result(self, result: ValidationResult | None) -> None:
        """Refresh the displayed validation state after revalidation."""
        self._render_result(result)
        self._update_export_button(result)
        if self.export_button is not None:
            self.export_button.setVisible(
                result is not None and result.is_signed and not result.error
            )
        self._update_receipt_button(result)

    @staticmethod
    def _receipt_target_signature(result: ValidationResult | None) -> SignatureInfo | None:
        """Choose a single signature for the receipt (multi-signed PDFs included)."""
        if result is None or result.error or not result.is_signed or not result.signatures:
            return None
        trusted_valid = [
            sig
            for sig in result.signatures
            if bool(getattr(sig, "trusted", False))
            and getattr(sig, "status", None) == SignatureStatus.VALID
        ]
        if trusted_valid:
            return trusted_valid[0]
        trusted = [sig for sig in result.signatures if bool(getattr(sig, "trusted", False))]
        if trusted:
            return trusted[0]
        with_trust_info = [
            sig
            for sig in result.signatures
            if getattr(sig, "trust_anchor", None)
            or getattr(sig, "chain_validation_result", None) is not None
        ]
        if with_trust_info:
            return with_trust_info[0]
        return result.signatures[0]

    @staticmethod
    def _can_save_receipt(result: ValidationResult | None) -> bool:
        """True for a signed result that exposes trust information."""
        if result is None or result.error or not result.is_signed or not result.signatures:
            return False
        return any(
            bool(getattr(sig, "trusted", False))
            or getattr(sig, "trust_anchor", None)
            or getattr(sig, "chain_validation_result", None) is not None
            for sig in result.signatures
        )

    def _update_receipt_button(self, result: ValidationResult | None) -> None:
        should_show = self._can_save_receipt(result)
        if should_show and self.receipt_button is None:
            receipt_button = QPushButton(_("Save verification receipt…"), self.footer)
            receipt_button.setObjectName("receiptButton")
            receipt_button.setAccessibleName(_("Save verification receipt…"))
            receipt_button.setAccessibleDescription(
                _("Save a separate verification receipt PDF for this signed document")
            )
            receipt_button.setToolTip(
                _("Save a separate verification receipt PDF for this signed document")
            )
            receipt_button.setAutoDefault(False)
            icons.apply_icon(receipt_button, "download", tone="ink", size=16)
            receipt_button.clicked.connect(self._on_save_receipt_clicked)
            self.receipt_button = receipt_button
            close_index = self._footer_buttons.indexOf(self.close_button)
            insert_index = max(0, close_index) if close_index >= 0 else 0
            export_index = (
                self._footer_buttons.indexOf(self.export_button)
                if self.export_button is not None
                else -1
            )
            if export_index >= 0:
                insert_index = export_index
            self._footer_buttons.insertWidget(insert_index, receipt_button)
        elif self.receipt_button is not None:
            self.receipt_button.setVisible(should_show)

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

    def _show_encrypted(
        self,
        content: QVBoxLayout,
        result: ValidationResult,
    ) -> None:
        self.state = "encrypted"
        content.addStretch(1)

        card, card_layout = self._make_state_card()
        card.setProperty("status", "warning")
        repolish(card)

        icon = IconLabel(
            "lock",
            "warning",
            24,
            card,
            accessible_name=_("Encrypted PDF"),
        )
        icon.setObjectName("validationSummaryIcon")
        icon.setFixedSize(48, 48)
        self.error_icon = icon
        card_layout.addWidget(icon, 0, Qt.AlignmentFlag.AlignHCenter)

        title = QLabel(_("Encrypted PDF"), card)
        title.setObjectName("sectionTitle")
        title.setWordWrap(True)
        title.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.encrypted_title = title
        card_layout.addWidget(title)

        if getattr(result, "error_code", None) == "password_incorrect":
            message = _("This PDF is encrypted, but the password is incorrect.")
        else:
            message = _("This PDF is encrypted. A password is required to validate its signatures.")
        label = QLabel(message, card)
        label.setObjectName("errorText")
        label.setWordWrap(True)
        label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        self.encrypted_label = label
        self.error_label = label
        self.error_message_label = label
        card_layout.addWidget(label)

        content.addWidget(card)
        content.addStretch(1)

    def _show_not_signed(
        self,
        content: QVBoxLayout,
        result: ValidationResult | None = None,
    ) -> None:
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

        if result is not None and result.encrypted:
            badge = QLabel(_("Encrypted PDF"), card)
            badge.setObjectName("modeBadge")
            badge.setAlignment(Qt.AlignmentFlag.AlignCenter)
            self.encrypted_label = badge
            self.encryption_badge = badge
            card_layout.addWidget(badge, 0, Qt.AlignmentFlag.AlignHCenter)

        content.addWidget(card)

        document_timestamps = list(result.document_timestamps) if result is not None else []
        if document_timestamps:
            heading = QLabel(_("Document timestamps"), self)
            heading.setObjectName("sectionTitle")
            heading.setWordWrap(True)
            content.addWidget(heading)
            container = QWidget(self)
            container_layout = QVBoxLayout(container)
            container_layout.setContentsMargins(0, 0, 0, 0)
            container_layout.setSpacing(10)
            for ts_info in document_timestamps:
                ts_card = self._create_document_timestamp_card(ts_info)
                self.document_timestamp_cards.append(ts_card)
                container_layout.addWidget(ts_card)
            self.cards_container = container
            content.addWidget(container)

        content.addStretch(1)

    def _show_signatures(
        self,
        content: QVBoxLayout,
        result: ValidationResult,
    ) -> None:
        self.state = "signatures"

        signatures = result.signatures
        all_statuses_valid = (
            all(sig.status == SignatureStatus.VALID for sig in signatures) if signatures else False
        )
        success = bool(result.all_trusted) and (all_statuses_valid or not signatures)
        if success:
            icon_name = "check"
            icon_tone = "success"
            status_text = _("All signatures are valid and trusted ({})").format(
                result.signature_count
            )
            status_property = "valid"
            chip_text = _("Valid")
            chip_status = "signed"
        else:
            icon_name = "alert-triangle"
            icon_tone = "warning"
            trusted_count = sum(1 for sig in signatures if sig.status == SignatureStatus.VALID)
            status_text = _("{}/{} valid and trusted signatures").format(
                trusted_count, result.signature_count
            )
            status_property = "warning"
            if (
                signatures
                and all(
                    sig.status in (SignatureStatus.VALID, SignatureStatus.INTACT_UNTRUSTED)
                    for sig in signatures
                )
                and any(sig.status == SignatureStatus.INTACT_UNTRUSTED for sig in signatures)
            ):
                chip_text = _("Untrusted")
            else:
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
        for ts_info in result.document_timestamps:
            ts_card = self._create_document_timestamp_card(ts_info)
            self.document_timestamp_cards.append(ts_card)
            container_layout.addWidget(ts_card)
        container_layout.addStretch(1)

        scroll.setWidget(container)
        self.cards_container = container
        content.addWidget(scroll, 1)

        file_text = (
            _("File: {} (encrypted)").format(result.file_path.name)
            if result.encrypted
            else _("File: {}").format(result.file_path.name)
        )
        file_label = QLabel(file_text, self)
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

        label_text, icon_name, icon_tone, status_prop = _status_display(sig.status)
        icon_accessible = label_text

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

        headline_label = QLabel(label_text, card)
        headline_label.setObjectName("signatureStatusHeadline")
        headline_label.setProperty("status", status_prop)
        headline_label.setWordWrap(True)
        bold_headline = headline_label.font()
        bold_headline.setBold(True)
        headline_label.setFont(bold_headline)
        details_layout.addWidget(headline_label)

        if sig.status_message:
            status_label = QLabel(sig.status_message, card)
            status_label.setWordWrap(True)
            status_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            status_label.setProperty("status", status_prop)
            if sig.status in (SignatureStatus.INVALID, SignatureStatus.REVOKED):
                status_label.setObjectName("errorText")
            elif sig.status != SignatureStatus.VALID:
                status_label.setObjectName("caption")
            details_layout.addWidget(status_label)

        issuer_label = QLabel(_("Issuer: {}").format(sig.certificate_issuer or _("Unknown")), card)
        issuer_label.setObjectName("muted")
        issuer_label.setWordWrap(True)
        issuer_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details_layout.addWidget(issuer_label)

        if sig.trust_anchor:
            anchor_label = QLabel(
                _("Trust anchor: {}").format(sig.trust_anchor),
                card,
            )
            anchor_label.setObjectName("trustAnchor")
            anchor_label.setWordWrap(True)
            anchor_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            details_layout.addWidget(anchor_label)

        if sig.trust_problem:
            problem_label = QLabel(
                _("Trust problem: {}").format(sig.trust_problem),
                card,
            )
            problem_label.setObjectName("trustProblem")
            problem_label.setWordWrap(True)
            problem_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            details_layout.addWidget(problem_label)

        if sig.certificate_bytes:
            fingerprint = _format_sha256_fingerprint(sig.certificate_bytes)
            fingerprint_label = QLabel(
                _("Certificate fingerprint (SHA-256): {}").format(fingerprint),
                card,
            )
            fingerprint_label.setObjectName("certificateFingerprint")
            fingerprint_label.setWordWrap(True)
            fingerprint_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            details_layout.addWidget(fingerprint_label)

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

        revocation_source = sig.revocation_source or _("revocation not checked")
        source_label = QLabel(
            _("Revocation source: {}").format(revocation_source),
            card,
        )
        source_label.setObjectName("revocationSource")
        source_label.setProperty("revocationSource", sig.revocation_source or "not_checked")
        source_label.setWordWrap(True)
        source_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details_layout.addWidget(source_label)

        timestamp_text = (
            _("Timestamp: trusted") if sig.timestamp_trusted else _("Timestamp: not trusted")
        )
        timestamp_label = QLabel(timestamp_text, card)
        timestamp_label.setObjectName("timestampStatus")
        timestamp_label.setProperty(
            "timestampStatus", "trusted" if sig.timestamp_trusted else "untrusted"
        )
        timestamp_label.setWordWrap(True)
        details_layout.addWidget(timestamp_label)

        if sig.validation_time is not None:
            validation_time_label = QLabel(
                _("Validation time: {}").format(sig.validation_time.strftime("%d/%m/%Y %H:%M")),
                card,
            )
            validation_time_label.setObjectName("validationTime")
            validation_time_label.setWordWrap(True)
            details_layout.addWidget(validation_time_label)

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

        trust_button: QPushButton | None = None
        if sig.status == SignatureStatus.INTACT_UNTRUSTED:
            candidate = None
            try:
                pdf_path = (
                    self.validation_result.file_path if self.validation_result is not None else None
                )
                candidate = issuer_candidate_for_signature(
                    sig,
                    pdf_path=pdf_path,
                    password=self._validation_password,
                )
            except Exception:
                candidate = None
            if candidate is not None:
                trust_button = QPushButton(_("Trust Issuer…"), card)
                trust_button.setObjectName("trustIssuerButton")
                trust_button.setAccessibleName(
                    _("Trust issuer certificate for {}").format(
                        sig.signer_name or _("Unknown signer")
                    )
                )
                trust_button.setAccessibleDescription(
                    _("Review the issuer certificate fingerprint before trusting it")
                )
                trust_button.setAutoDefault(False)
                icons.apply_icon(trust_button, "shield-check", tone="ink", size=16)
                trust_button.clicked.connect(
                    lambda _checked=False, cert=candidate, info=sig: self._on_trust_issuer(
                        cert, info
                    )
                )
                self.trust_issuer_buttons.append(trust_button)

        if sig.certificate_bytes or trust_button is not None:
            button_row = QHBoxLayout()
            button_row.setContentsMargins(36, 0, 0, 0)
            if trust_button is not None:
                button_row.addWidget(trust_button)
            if sig.certificate_bytes:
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

    def _create_document_timestamp_card(self, ts_info: DocumentTimestampValidation) -> QFrame:
        card = QFrame(self)
        card.setObjectName("documentTimestampCard")
        card.setFrameShape(QFrame.Shape.NoFrame)
        status_value = getattr(ts_info.status, "value", "unknown")
        card.setProperty("status", status_value)
        repolish(card)

        layout = QVBoxLayout(card)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(6)

        label_text, icon_name, icon_tone, status_prop = _document_timestamp_status_display(
            ts_info.status
        )
        header = QHBoxLayout()
        header.setSpacing(10)
        status_icon = IconLabel(
            icon_name,
            icon_tone,
            16,
            card,
            accessible_name=label_text,
        )
        status_icon.setObjectName("signatureStatusIcon")
        status_icon.setProperty("status", status_prop)
        status_icon.setFixedSize(28, 28)
        repolish(status_icon)
        header.addWidget(status_icon, 0, Qt.AlignmentFlag.AlignVCenter)

        title = QLabel(
            _("Document timestamp: {}").format(ts_info.field_name),
            card,
        )
        title.setObjectName("sectionTitle")
        title.setWordWrap(True)
        header.addWidget(title, 1)
        layout.addLayout(header)

        details = QVBoxLayout()
        details.setContentsMargins(36, 0, 0, 0)
        details.setSpacing(4)
        headline = QLabel(label_text, card)
        headline.setObjectName("signatureStatusHeadline")
        headline.setProperty("status", status_prop)
        headline.setWordWrap(True)
        details.addWidget(headline)
        message = QLabel(ts_info.message, card)
        message.setWordWrap(True)
        message.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details.addWidget(message)
        trusted_label = QLabel(
            _("Timestamp: trusted") if ts_info.trusted else _("Timestamp: not trusted"),
            card,
        )
        trusted_label.setObjectName("timestampStatus")
        trusted_label.setProperty("timestampStatus", "trusted" if ts_info.trusted else "untrusted")
        details.addWidget(trusted_label)
        if ts_info.signing_time is not None:
            details.addWidget(
                QLabel(
                    _("Signing time: {}").format(ts_info.signing_time.strftime("%d/%m/%Y %H:%M")),
                    card,
                )
            )
        details.addWidget(
            QLabel(
                _("Validation time: {}").format(ts_info.validation_time.strftime("%d/%m/%Y %H:%M")),
                card,
            )
        )
        layout.addLayout(details)
        return card

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------
    def set_validation_password(self, password: str | None) -> None:
        """Provide an in-memory password for encrypted PDF chain discovery."""
        if password == self._validation_password:
            return
        self._validation_password = password
        if self.validation_result is not None:
            self._render_result(self.validation_result)
            self._update_export_button(self.validation_result)
            if self.export_button is not None:
                self.export_button.setVisible(
                    self.validation_result.is_signed and not self.validation_result.error
                )
            self._update_receipt_button(self.validation_result)

    def _get_trust_store(self) -> TrustStore:
        if self._trust_store is None:
            self._trust_store = default_trust_store()
        return self._trust_store

    def _on_trust_issuer(self, candidate: object, sig_info: SignatureInfo) -> None:
        dialog = TrustIssuerDialog(
            self,
            certificate=candidate,
            trust_store=self._get_trust_store(),
        )
        self._trust_issuer_dialog = dialog
        result = dialog.exec()
        if result in (None, False, 0, QDialog.DialogCode.Rejected):
            return
        stored = getattr(dialog, "trusted_certificate", None) or candidate
        self.last_trusted_certificate = stored
        for button in self.trust_issuer_buttons:
            button.setEnabled(False)
        self.trust_updated.emit(stored)

    def _on_save_receipt_clicked(self) -> None:
        result = self.validation_result
        if result is None or not result.file_path:
            return
        pdf_path = Path(result.file_path)
        default_path = pdf_path.with_name(f"{pdf_path.stem}_receipt.pdf")
        filename, _selected_filter = QFileDialog.getSaveFileName(
            self,
            _("Save verification receipt"),
            str(default_path),
            _("PDF files (*.pdf)"),
        )
        if not filename:
            return
        verification = self._receipt_target_signature(result)
        if verification is None:
            return
        password = self._validation_password
        try:
            receipt_path = build_verification_receipt(
                verification,
                pdf_path,
                Path(filename),
                password=password,
            )
        except Exception as exc:
            detail = str(exc).strip() or type(exc).__name__
            if password:
                detail = detail.replace(password, "[REDACTED]")
            message = _("Could not save verification receipt: {}").format(detail)
            logger.warning(f"Could not save verification receipt: {type(exc).__name__}")
            QMessageBox.warning(self, _("Verification receipt"), message)
            return
        finally:
            password = None
        self.last_saved_receipt = receipt_path
        self.receipt_saved.emit(str(receipt_path))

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
