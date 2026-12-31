"""Certificate details viewer dialog (PySide6)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QScrollArea,
    QTabWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.core.certificate import X509Details, X509Parser
from pdfsigner.gui import icons
from pdfsigner.gui.widgets.ui_kit import DialogHeader
from pdfsigner.i18n import _


def format_thumbprint(value: str) -> str:
    """Format a hex thumbprint with a colon every two characters."""
    if not value:
        return ""
    clean = value.replace(":", "").replace(" ", "")
    return ":".join(clean[i : i + 2] for i in range(0, len(clean), 2))


class _ThumbprintLabel(QLabel):
    """Mono label that wraps long colon-separated thumbprints without altering text()."""

    def __init__(self, text: str = "", parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self._plain_text = ""
        self.set_thumbprint_text(text)

    def set_thumbprint_text(self, text: str) -> None:
        self._plain_text = text
        wrapped = text.replace(":", ":\u200b")
        super().setText(wrapped)

    def text(self) -> str:
        return self._plain_text


def _field(obj: Any, key: str, default: str = "") -> Any:
    """Read a field from a mapping or object, tolerating both shapes."""
    if obj is None:
        return default
    if isinstance(obj, dict):
        return obj.get(key, default)
    return getattr(obj, key, default)


class CertificateDetailsDialog(QDialog):
    """Modal dialog displaying X.509 certificate information in tabs."""

    def __init__(
        self,
        parent: QWidget | None = None,
        cert_bytes: bytes | None = None,
        cert_details: X509Details | None = None,
    ) -> None:
        super().__init__(parent)

        if cert_bytes is None and cert_details is None:
            raise ValueError("Either cert_bytes or cert_details must be provided")

        if cert_details is None:
            if cert_bytes is None:
                raise ValueError("cert_bytes must not be None when cert_details is not provided")
            details = X509Parser.parse(cert_bytes)
        else:
            details = cert_details

        self._details = details
        self.details = details
        self.thumbprint_labels: dict[str, QLabel] = {}
        self.copy_buttons: dict[str, QToolButton] = {}

        self.setWindowTitle(_("Certificate Details"))
        self.setModal(True)
        self.resize(620, 560)
        self.setMinimumSize(520, 440)

        self._build_ui()

    # ------------------------------------------------------------------
    # UI construction helpers
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(12)

        details = self._details
        subject = details.subject_dn or {}
        issuer = details.issuer_dn or {}
        subject_cn = subject.get("CN") or _("Certificate details")
        subject_parts = [str(subject[key]) for key in ("O", "OU") if subject.get(key)]
        issuer_cn = issuer.get("CN") or _("Unknown")
        subject_parts.append(_("Issued by {}").format(issuer_cn))
        self.header = DialogHeader(subject_cn, " · ".join(subject_parts), self)
        root.addWidget(self.header)

        self.tabs = QTabWidget(self)
        self.tab_widget = self.tabs
        self.tabs.addTab(self._create_general_tab(), _("General"))
        self.tabs.addTab(self._create_details_tab(), _("Details"))
        self.tabs.addTab(self._create_extensions_tab(), _("Extensions"))
        self.tabs.addTab(self._create_thumbprints_tab(), _("Thumbprints"))
        root.addWidget(self.tabs, 1)

        footer = QFrame(self)
        footer.setObjectName("dialogFooter")
        buttons = QHBoxLayout(footer)
        buttons.setContentsMargins(0, 12, 0, 0)
        buttons.setSpacing(8)
        buttons.addStretch(1)
        self.close_button = QPushButton(_("Close"), footer)
        self.close_button.setObjectName("primaryButton")
        self.close_button.setAccessibleName(_("Close"))
        self.close_button.setDefault(True)
        self.close_button.clicked.connect(self.accept)
        buttons.addWidget(self.close_button)
        root.addWidget(footer)

    @staticmethod
    def _scroll_page() -> tuple[QWidget, QVBoxLayout, QScrollArea]:
        page = QWidget()
        layout = QVBoxLayout(page)
        layout.setContentsMargins(14, 14, 14, 14)
        layout.setSpacing(12)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setFrameShape(QFrame.Shape.NoFrame)
        scroll.setWidget(page)
        return page, layout, scroll

    @staticmethod
    def _make_group(title: str) -> tuple[QGroupBox, QVBoxLayout]:
        group = QGroupBox(title)
        layout = QVBoxLayout(group)
        layout.setContentsMargins(14, 18, 14, 12)
        layout.setSpacing(8)
        return group, layout

    @staticmethod
    def _add_form_row(form: QFormLayout, label: str, value: str) -> QLabel:
        value_label = QLabel(value if value not in (None, "") else "—")
        value_label.setWordWrap(True)
        value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        label_widget = QLabel(label)
        label_widget.setObjectName("caption")
        form.addRow(label_widget, value_label)
        return value_label

    @staticmethod
    def _format_datetime(dt: datetime | None) -> str:
        if dt is None:
            return "—"
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    # ------------------------------------------------------------------
    # General tab
    # ------------------------------------------------------------------
    def _create_general_tab(self) -> QScrollArea:
        _page, layout, scroll = self._scroll_page()
        details = self._details
        subject = details.subject_dn or {}
        issuer = details.issuer_dn or {}

        issued_to, to_layout = self._make_group(_("Issued To"))
        to_form = QFormLayout()
        to_form.setSpacing(8)
        self._add_form_row(to_form, _("Common Name (CN)"), subject.get("CN") or _("Unknown"))
        if subject.get("O"):
            self._add_form_row(to_form, _("Organization (O)"), subject["O"])
        if subject.get("OU"):
            self._add_form_row(to_form, _("Organizational Unit (OU)"), subject["OU"])
        to_layout.addLayout(to_form)
        layout.addWidget(issued_to)

        issued_by, by_layout = self._make_group(_("Issued By"))
        by_form = QFormLayout()
        by_form.setSpacing(8)
        self._add_form_row(by_form, _("Common Name (CN)"), issuer.get("CN") or _("Unknown"))
        if issuer.get("O"):
            self._add_form_row(by_form, _("Organization (O)"), issuer["O"])
        by_layout.addLayout(by_form)
        layout.addWidget(issued_by)

        validity, validity_layout = self._make_group(_("Validity Period"))
        validity_form = QFormLayout()
        validity_form.setSpacing(8)
        self._add_form_row(
            validity_form, _("Valid From"), self._format_datetime(details.not_before)
        )
        self._add_form_row(validity_form, _("Valid To"), self._format_datetime(details.not_after))
        validity_layout.addLayout(validity_form)
        layout.addWidget(validity)

        usage_group, usage_layout = self._make_group(_("Key Usage"))
        usages = details.key_usage or []
        if usages:
            badge_container = QWidget()
            grid = QGridLayout(badge_container)
            grid.setContentsMargins(0, 0, 0, 0)
            grid.setSpacing(6)
            for index, usage in enumerate(usages):
                badge = QLabel(usage)
                badge.setObjectName("modeBadge")
                grid.addWidget(badge, index // 3, index % 3)
            usage_layout.addWidget(badge_container)
        else:
            none_label = QLabel(_("None"))
            none_label.setObjectName("muted")
            usage_layout.addWidget(none_label)
        layout.addWidget(usage_group)

        layout.addStretch(1)
        return scroll

    # ------------------------------------------------------------------
    # Details tab
    # ------------------------------------------------------------------
    def _create_details_tab(self) -> QScrollArea:
        _page, layout, scroll = self._scroll_page()
        details = self._details

        subject_group, subject_layout = self._make_group(_("Subject"))
        subject_form = QFormLayout()
        subject_form.setSpacing(8)
        subject_dn = details.subject_dn or {}
        if subject_dn:
            for key, value in subject_dn.items():
                self._add_form_row(subject_form, str(key), str(value))
        else:
            self._add_form_row(subject_form, _("Distinguished Name"), "—")
        subject_layout.addLayout(subject_form)
        layout.addWidget(subject_group)

        issuer_group, issuer_layout = self._make_group(_("Issuer"))
        issuer_form = QFormLayout()
        issuer_form.setSpacing(8)
        issuer_dn = details.issuer_dn or {}
        if issuer_dn:
            for key, value in issuer_dn.items():
                self._add_form_row(issuer_form, str(key), str(value))
        else:
            self._add_form_row(issuer_form, _("Distinguished Name"), "—")
        issuer_layout.addLayout(issuer_form)
        layout.addWidget(issuer_group)

        serial_group, serial_layout = self._make_group(_("Serial Number"))
        serial_form = QFormLayout()
        serial_form.setSpacing(8)
        serial_hex_label = self._add_form_row(
            serial_form, _("Hexadecimal"), details.serial_number or "—"
        )
        serial_hex_label.setObjectName("mono")
        serial_dec_label = self._add_form_row(
            serial_form,
            _("Decimal"),
            details.serial_number_decimal or "—",
        )
        serial_dec_label.setObjectName("mono")
        serial_layout.addLayout(serial_form)
        layout.addWidget(serial_group)

        key_group, key_layout = self._make_group(_("Public Key"))
        key_form = QFormLayout()
        key_form.setSpacing(8)
        self._add_form_row(key_form, _("Algorithm"), details.public_key_algorithm or "—")
        size_text = f"{details.public_key_size} bits" if details.public_key_size else "—"
        self._add_form_row(key_form, _("Size"), size_text)
        self._add_form_row(key_form, _("Signature Algorithm"), details.signature_algorithm or "—")
        key_layout.addLayout(key_form)
        layout.addWidget(key_group)

        eku = details.extended_key_usage or []
        if eku:
            eku_group, eku_layout = self._make_group(_("Extended Key Usage"))
            for usage in eku:
                label = QLabel(str(usage))
                label.setWordWrap(True)
                label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                eku_layout.addWidget(label)
            layout.addWidget(eku_group)

        sans = details.subject_alt_names or []
        if sans:
            san_group, san_layout = self._make_group(_("Subject Alternative Names"))
            for san in sans:
                label = QLabel(str(san))
                label.setWordWrap(True)
                label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                san_layout.addWidget(label)
            layout.addWidget(san_group)

        crl_points = details.crl_distribution_points or []
        if crl_points:
            crl_group, crl_layout = self._make_group(_("CRL Distribution Points"))
            crl_form = QFormLayout()
            crl_form.setSpacing(8)
            for url in crl_points:
                self._add_form_row(crl_form, _("URL"), str(url))
            crl_layout.addLayout(crl_form)
            layout.addWidget(crl_group)

        ocsp = details.ocsp_responders or []
        if ocsp:
            ocsp_group, ocsp_layout = self._make_group(_("OCSP Responders"))
            ocsp_form = QFormLayout()
            ocsp_form.setSpacing(8)
            for url in ocsp:
                self._add_form_row(ocsp_form, _("URL"), str(url))
            ocsp_layout.addLayout(ocsp_form)
            layout.addWidget(ocsp_group)

        layout.addStretch(1)
        return scroll

    # ------------------------------------------------------------------
    # Extensions tab
    # ------------------------------------------------------------------
    def _create_extensions_tab(self) -> QScrollArea:
        _page, layout, scroll = self._scroll_page()
        details = self._details

        policies = details.certificate_policies or []
        if policies:
            policies_group, policies_layout = self._make_group(_("Certificate Policies"))
            for policy in policies:
                oid = str(_field(policy, "oid", "—"))
                qualifiers = _field(policy, "qualifiers", "")
                policy_frame = QFrame()
                policy_layout = QVBoxLayout(policy_frame)
                policy_layout.setContentsMargins(0, 4, 0, 4)
                policy_layout.setSpacing(2)
                oid_label = QLabel(f"OID: {oid}")
                oid_label.setObjectName("fileName")
                oid_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                policy_layout.addWidget(oid_label)
                if qualifiers:
                    qual_label = QLabel(_("Qualifiers: {}").format(qualifiers))
                    qual_label.setWordWrap(True)
                    qual_label.setObjectName("muted")
                    qual_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                    policy_layout.addWidget(qual_label)
                policies_layout.addWidget(policy_frame)
            layout.addWidget(policies_group)

        extensions = details.all_extensions or []
        ext_group, ext_layout = self._make_group(_("X.509 Extensions"))
        description = QLabel(
            _("All extensions present in this certificate with their OIDs and values")
        )
        description.setObjectName("muted")
        description.setWordWrap(True)
        ext_layout.addWidget(description)

        if not extensions:
            no_ext = QLabel(_("No extensions found"))
            no_ext.setObjectName("muted")
            ext_layout.addWidget(no_ext)
        else:
            for extension in extensions:
                name = str(_field(extension, "name", _("Unknown")))
                oid = str(_field(extension, "oid", "—"))
                critical = _field(extension, "critical", "No")
                value = str(_field(extension, "value", ""))

                ext_frame = QFrame()
                ext_frame.setObjectName("insetCard")
                ext_frame_layout = QVBoxLayout(ext_frame)
                ext_frame_layout.setContentsMargins(10, 8, 10, 8)
                ext_frame_layout.setSpacing(2)

                header = QHBoxLayout()
                header.setContentsMargins(0, 0, 0, 0)
                header.setSpacing(8)
                name_label = QLabel(name)
                name_label.setObjectName("sectionTitle")
                header.addWidget(name_label, 1)
                is_critical = critical is True or str(critical).lower() in ("yes", "true", "1")
                if is_critical:
                    critical_label = QLabel(_("Critical"))
                    critical_label.setObjectName("errorText")
                    critical_label.setToolTip(_("Critical extension"))
                    header.addWidget(critical_label)
                ext_frame_layout.addLayout(header)

                oid_label = QLabel(f"OID: {oid}")
                oid_label.setObjectName("muted")
                oid_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                ext_frame_layout.addWidget(oid_label)

                value_label = QLabel(value if value else "—")
                value_label.setWordWrap(True)
                value_label.setObjectName("muted")
                value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
                ext_frame_layout.addWidget(value_label)

                ext_layout.addWidget(ext_frame)

        layout.addWidget(ext_group)
        layout.addStretch(1)
        return scroll

    # ------------------------------------------------------------------
    # Thumbprints tab
    # ------------------------------------------------------------------
    def _create_thumbprints_tab(self) -> QScrollArea:
        _page, layout, scroll = self._scroll_page()
        details = self._details

        description = QLabel(
            _("Thumbprints are cryptographic hashes that uniquely identify this certificate")
        )
        description.setObjectName("muted")
        description.setWordWrap(True)
        layout.addWidget(description)

        rows = (
            ("SHA-256", details.thumbprint_sha256 or ""),
            ("SHA-1", details.thumbprint_sha1 or ""),
        )
        for title, raw_value in rows:
            formatted = format_thumbprint(raw_value)
            frame = QFrame()
            frame.setObjectName("insetCard")
            row_layout = QHBoxLayout(frame)
            row_layout.setContentsMargins(12, 10, 12, 10)
            row_layout.setSpacing(10)

            text_layout = QVBoxLayout()
            text_layout.setContentsMargins(0, 0, 0, 0)
            text_layout.setSpacing(3)
            title_label = QLabel(title)
            title_label.setObjectName("sectionTitle")
            text_layout.addWidget(title_label)

            value_label = _ThumbprintLabel(formatted if formatted else _("Not available"))
            value_label.setObjectName("mono")
            value_label.setWordWrap(True)
            value_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            value_label.setAccessibleName(_("{} thumbprint").format(title))
            text_layout.addWidget(value_label)
            self.thumbprint_labels[title] = value_label
            row_layout.addLayout(text_layout, 1)

            copy_button = QToolButton()
            copy_button.setObjectName("iconButton")
            copy_button.setToolTip(_("Copy to clipboard"))
            copy_button.setAccessibleName(_("Copy {} thumbprint").format(title))
            icons.apply_icon(copy_button, "copy", tone="ink", size=16)
            copy_button.clicked.connect(
                lambda _checked=False, value=formatted: self._copy_to_clipboard(value)
            )
            self.copy_buttons[title] = copy_button
            row_layout.addWidget(copy_button, 0, Qt.AlignmentFlag.AlignVCenter)

            layout.addWidget(frame)

        layout.addStretch(1)
        return scroll

    def _copy_to_clipboard(self, text: str) -> None:
        clipboard = QApplication.clipboard()
        if clipboard is not None:
            clipboard.setText(text)
