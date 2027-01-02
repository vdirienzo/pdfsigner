"""Explicit trust confirmation dialog for an untrusted signature issuer."""

from __future__ import annotations

from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from loguru import logger
from PySide6.QtCore import Qt, Signal
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.core.certificate.trust_actions import (
    default_trust_store,
    format_certificate_fingerprint,
    issuer_candidate_for_signature,
    trust_issuer,
)
from pdfsigner.core.certificate.trust_store import TrustStore
from pdfsigner.core.platform.trust_sources import parse_certificates
from pdfsigner.gui import icons
from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.widgets.ui_kit import DialogHeader
from pdfsigner.i18n import _


def _parse_certificate_input(certificate: Any) -> x509.Certificate:
    if isinstance(certificate, x509.Certificate):
        return certificate
    if isinstance(certificate, (bytes, bytearray)):
        parsed = parse_certificates(bytes(certificate))
        if len(parsed) == 1:
            return parsed[0]
    if any(
        hasattr(certificate, attribute)
        for attribute in ("certificate_bytes", "chain_validation_result", "signatures")
    ):
        candidate = issuer_candidate_for_signature(certificate)
        if candidate is not None:
            return candidate
    dump = getattr(certificate, "dump", None)
    if callable(dump):
        try:
            return x509.load_der_x509_certificate(dump())
        except Exception as exc:
            logger.debug(f"Could not parse certificate object: {exc}")
    public_bytes = getattr(certificate, "public_bytes", None)
    if callable(public_bytes):
        try:
            return x509.load_der_x509_certificate(public_bytes(serialization.Encoding.DER))
        except Exception as exc:
            logger.debug(f"Could not parse certificate object: {exc}")
    raise ValueError("A valid certificate is required to trust an issuer")


class TrustIssuerDialog(QDialog):
    """Modal confirmation showing issuer identity and SHA-256 fingerprint."""

    trust_added = Signal(object)
    trust_updated = Signal(object)

    def __init__(
        self,
        parent: QWidget | None = None,
        certificate: Any = None,
        trust_store: TrustStore | None = None,
        *,
        cert: Any = None,
    ) -> None:
        if certificate is None and cert is not None:
            certificate = cert
        if isinstance(parent, TrustStore):
            if trust_store is None:
                trust_store = parent
            if isinstance(certificate, QWidget):
                parent = certificate
                certificate = None
            else:
                parent = None
        elif parent is not None and not isinstance(parent, QWidget):
            # Support TrustIssuerDialog(certificate, trust_store=...) calls.
            if certificate is None:
                certificate = parent
            elif isinstance(certificate, TrustStore):
                if trust_store is None:
                    trust_store = certificate
                certificate = parent
            parent = None
        if isinstance(certificate, TrustStore):
            if trust_store is None:
                trust_store = certificate
            certificate = None
        if certificate is None:
            raise ValueError("A certificate is required to trust an issuer")

        super().__init__(parent)
        self.certificate = _parse_certificate_input(certificate)
        self.cert = self.certificate
        self.trust_store = trust_store if trust_store is not None else default_trust_store()
        self.trusted_certificate: x509.Certificate | None = None
        self.fingerprint = format_certificate_fingerprint(self.certificate)
        self.fingerprint_sha256 = self.fingerprint

        self.setWindowTitle(_("Trust Issuer"))
        self.setModal(True)
        self.resize(640, 520)
        self.setMinimumSize(540, 440)
        self.setAccessibleName(_("Trust Issuer"))
        self.setAccessibleDescription(
            _("Review the certificate fingerprint before adding it as a trust anchor")
        )

        root = QVBoxLayout(self)
        root.setContentsMargins(22, 20, 22, 16)
        root.setSpacing(12)

        subject = self.certificate.subject
        subject_cn = subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)
        title = str(subject_cn[0].value) if subject_cn else _("Certificate issuer")
        self.header = DialogHeader(
            _("Trust Issuer"),
            _("Review the certificate before adding it as a trust anchor"),
            self,
        )
        self.header.title_label.setText(title)
        root.addWidget(self.header)

        self.card = QFrame(self)
        self.card.setObjectName("signatureCard")
        card_layout = QVBoxLayout(self.card)
        card_layout.setContentsMargins(16, 14, 16, 14)
        card_layout.setSpacing(8)

        details_row = QHBoxLayout()
        details_row.setSpacing(10)
        self.icon = IconLabel(
            "shield",
            "warning",
            18,
            self.card,
            accessible_name=_("Trust issuer"),
        )
        self.icon.setObjectName("trustIssuerIcon")
        self.icon.setFixedSize(32, 32)
        details_row.addWidget(self.icon, 0, Qt.AlignmentFlag.AlignTop)
        details_layout = QVBoxLayout()
        details_layout.setSpacing(6)
        details_row.addLayout(details_layout, 1)

        self.subject_label = QLabel(
            _("Subject: {}").format(self.certificate.subject.rfc4514_string()),
            self.card,
        )
        self.subject_label.setObjectName("trustIssuerSubject")
        self.subject_label.setWordWrap(True)
        self.subject_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details_layout.addWidget(self.subject_label)

        self.issuer_label = QLabel(
            _("Issuer: {}").format(self.certificate.issuer.rfc4514_string()),
            self.card,
        )
        self.issuer_label.setObjectName("trustIssuerIssuer")
        self.issuer_label.setWordWrap(True)
        self.issuer_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details_layout.addWidget(self.issuer_label)

        valid_from = self.certificate.not_valid_before_utc.strftime("%Y-%m-%d %H:%M UTC")
        valid_until = self.certificate.not_valid_after_utc.strftime("%Y-%m-%d %H:%M UTC")
        self.validity_label = QLabel(
            _("Valid from {} to {}").format(valid_from, valid_until),
            self.card,
        )
        self.validity_label.setObjectName("trustIssuerValidity")
        self.validity_label.setWordWrap(True)
        details_layout.addWidget(self.validity_label)

        self.fingerprint_label = QLabel(
            _("SHA-256 fingerprint: {}").format(self.fingerprint),
            self.card,
        )
        self.fingerprint_label.setObjectName("certificateFingerprint")
        self.fingerprint_label.setWordWrap(True)
        self.fingerprint_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        details_layout.addWidget(self.fingerprint_label)

        card_layout.addLayout(details_row)
        root.addWidget(self.card)

        self.warning_card = QFrame(self)
        self.warning_card.setObjectName("summaryCard")
        self.warning_card.setProperty("status", "warning")
        warning_layout = QHBoxLayout(self.warning_card)
        warning_layout.setContentsMargins(14, 12, 14, 12)
        warning_layout.setSpacing(10)
        warning_icon = IconLabel(
            "alert-triangle",
            "warning",
            16,
            self.warning_card,
            accessible_name=_("Trust warning"),
        )
        warning_icon.setFixedSize(26, 26)
        warning_layout.addWidget(warning_icon, 0, Qt.AlignmentFlag.AlignTop)
        self.warning_label = QLabel(
            _(
                "This adds the certificate to the PDFSigner trust store, not to the "
                "operating system keychain. Every certificate issued by this issuer "
                "will be trusted."
            ),
            self.warning_card,
        )
        self.warning_label.setObjectName("caption")
        self.warning_label.setWordWrap(True)
        warning_layout.addWidget(self.warning_label, 1)
        root.addWidget(self.warning_card)

        self.confirm_checkbox = QCheckBox(_("I verified this fingerprint"), self)
        self.confirm_checkbox.setObjectName("trustIssuerConfirmCheckBox")
        self.confirm_checkbox.setAccessibleName(_("I verified this fingerprint"))
        self.confirm_checkbox.setAccessibleDescription(
            _("Confirm that the SHA-256 fingerprint matches the one provided by the issuer")
        )
        self.confirm_checkbox.toggled.connect(self._on_confirm_toggled)
        self.confirm_check = self.confirm_checkbox
        root.addWidget(self.confirm_checkbox)

        self.error_label = QLabel("", self)
        self.error_label.setObjectName("errorText")
        self.error_label.setWordWrap(True)
        self.error_label.setAccessibleName(_("Trust error"))
        self.error_label.setVisible(False)
        root.addWidget(self.error_label)

        root.addStretch(1)

        footer = QFrame(self)
        footer.setObjectName("dialogFooter")
        buttons = QHBoxLayout(footer)
        buttons.setContentsMargins(0, 12, 0, 0)
        buttons.setSpacing(8)
        buttons.addStretch(1)

        self.cancel_button = QPushButton(_("Cancel"), footer)
        self.cancel_button.setObjectName("ghostButton")
        self.cancel_button.setAccessibleName(_("Cancel"))
        self.cancel_button.setAutoDefault(False)
        self.cancel_button.clicked.connect(self.reject)
        buttons.addWidget(self.cancel_button)

        self.trust_button = QPushButton(_("Trust certificate"), footer)
        self.trust_button.setObjectName("primaryButton")
        self.trust_button.setAccessibleName(_("Trust certificate"))
        self.trust_button.setAccessibleDescription(
            _("Add this certificate as a trust anchor in PDFSigner")
        )
        icons.apply_icon(self.trust_button, "shield", tone="on_accent", size=16)
        self.trust_button.setEnabled(False)
        self.trust_button.setDefault(False)
        self.trust_button.setAutoDefault(False)
        self.trust_button.clicked.connect(self.accept)
        buttons.addWidget(self.trust_button)
        self.accept_button = self.trust_button
        root.addWidget(footer)

        self.confirm_checkbox.setFocus()

    # ------------------------------------------------------------------
    # State / actions
    # ------------------------------------------------------------------
    def _on_confirm_toggled(self, checked: bool) -> None:
        self.trust_button.setEnabled(checked)
        if checked:
            self.error_label.setVisible(False)

    def _set_error(self, message: str) -> None:
        self.error_label.setText(message)
        self.error_label.setVisible(True)

    def accept(self) -> None:  # noqa: D401 - Qt override
        if not self.confirm_checkbox.isChecked():
            self._set_error(
                _("Confirm that you verified the fingerprint before trusting this certificate.")
            )
            return
        if self.trusted_certificate is None:
            try:
                stored = trust_issuer(self.certificate, self.trust_store)
            except Exception as exc:
                logger.warning(f"Could not trust issuer certificate: {exc}")
                self._set_error(_("Could not trust certificate: {}").format(exc))
                return
            self.trusted_certificate = stored
            self.trust_added.emit(stored)
            self.trust_updated.emit(stored)
        super().accept()
