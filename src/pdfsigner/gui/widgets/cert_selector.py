"""Signing certificate selector widget.

The widget is purely presentational: loading certificates from the token is
performed by workers managed by MainWindow. It offers a combo box, a refresh
button that emits ``refresh_requested`` and a compact details area.
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import datetime
from html import escape
from pathlib import Path

from PySide6.QtCore import Qt, Signal, Slot
from PySide6.QtWidgets import (
    QComboBox,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.gui import icons, theme
from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.models import CertificateChoice
from pdfsigner.i18n import _


def format_certificate_date(value: str) -> str:
    """Format an ISO-8601 certificate timestamp as ``YYYY-MM-DD``."""
    text = str(value).strip()
    if not text:
        return ""
    normalized = text[:-1] + "+00:00" if text.endswith(("Z", "z")) else text
    try:
        return datetime.fromisoformat(normalized).date().isoformat()
    except ValueError:
        pass
    if len(text) >= 10:
        try:
            return datetime.fromisoformat(text[:10]).date().isoformat()
        except ValueError:
            pass
    return text


def _format_combo_item(certificate: CertificateChoice) -> str:
    """Compact label for the closed combo; full details live in the tooltip/card."""
    if certificate.days_until_expiry <= 0:
        expiry = _("expired")
    else:
        expiry = _("{} d").format(certificate.days_until_expiry)
    return f"{certificate.display_name} · {expiry}"


def _format_certificate_origin(certificate: CertificateChoice) -> str:
    """Human-readable certificate source (USB token or PKCS#12 file)."""
    if certificate.source == "pkcs12":
        filename = (
            certificate.p12_path.name
            if certificate.p12_path is not None
            else certificate.display_name
        )
        return _("Source: PKCS#12 file ({})").format(filename)
    return _("Source: USB token")


def _format_combo_tooltip(certificate: CertificateChoice) -> str:
    """Full certificate summary shown in the combo and item tooltips."""
    issuer = certificate.issuer or certificate.issuer_name
    valid_until = format_certificate_date(certificate.not_after)
    if certificate.days_until_expiry <= 0:
        expiry = _("Expired")
    else:
        expiry = _("Expires in {} day(s)").format(certificate.days_until_expiry)
        if certificate.is_expiring_soon:
            expiry = _("{} (expiring soon)").format(expiry)
    return "\n".join(
        (
            certificate.display_name,
            certificate.subject,
            _("Issuer: {}").format(issuer),
            _("Serial: {}").format(certificate.serial_number),
            _("Valid until: {}").format(valid_until),
            expiry,
            _format_certificate_origin(certificate),
        )
    )


def _format_details(certificate: CertificateChoice) -> str:
    """Render the certificate summary card text as safe rich text."""
    issuer = certificate.issuer or certificate.issuer_name
    valid_until = format_certificate_date(certificate.not_after)
    if certificate.days_until_expiry <= 0:
        expiry = _("Expired")
    else:
        expiry = _("Expires in {} day(s)").format(certificate.days_until_expiry)
        if certificate.is_expiring_soon:
            expiry = _("{} (expiring soon)").format(expiry)
    serial_html = (
        f"<span style=\"font-family: '{theme.FONT_MONO_FAMILY}';\">"
        f"{escape(certificate.serial_number)}</span>"
    )
    lines = (
        f"<b>{escape(certificate.display_name)}</b>",
        escape(_("Issuer: {}").format(issuer)),
        _("Serial: {}").format(serial_html),
        escape(_("Valid until: {}").format(valid_until)),
        escape(expiry),
        escape(_format_certificate_origin(certificate)),
    )
    return "<br>".join(lines)


def _repolish(widget: QWidget) -> None:
    """Re-evaluate style-sheet selectors after objectName/property changes."""
    style = widget.style()
    style.unpolish(widget)
    style.polish(widget)
    widget.update()


class CertificateSelectorWidget(QWidget):
    """Certificate combo with refresh action and expiry details.

    Signals:
        selection_changed: emitted with the selected ``CertificateChoice`` or
            ``None`` when no certificate is selected.
        refresh_requested: emitted when the user presses Refresh.
        import_requested: emitted when the user presses Import .p12….
    """

    selection_changed = Signal(object)
    refresh_requested = Signal()
    import_requested = Signal()
    recent_requested = Signal(object)
    recent_remove_requested = Signal(object)

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setAccessibleName(_("Certificate selector"))
        self.setAccessibleDescription(_("Choose the token certificate used to sign PDF documents."))
        self._loading = False
        self._import_enabled = True
        self._empty_message = _("No certificate loaded")
        self._empty_is_error = False

        root = QVBoxLayout(self)
        root.setContentsMargins(0, 0, 0, 0)
        root.setSpacing(6)

        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(6)
        self.status_icon = IconLabel("certificate", tone="muted", size=18, parent=self)
        header_row.addWidget(self.status_icon, 0, Qt.AlignmentFlag.AlignVCenter)
        self.title_label = QLabel(_("Signing certificate"), self)
        self.title_label.setObjectName("sectionTitle")
        header_row.addWidget(self.title_label)
        header_row.addStretch(1)

        self.refresh_button = QPushButton(_("Refresh"), self)
        self.refresh_button.setObjectName("ghostButton")
        self.refresh_button.setToolTip(_("Reload certificates from the token (F5)"))
        self.refresh_button.setAccessibleName(_("Refresh certificates"))
        self.refresh_button.setAccessibleDescription(
            _("Read the available signing certificates from the connected token")
        )
        icons.apply_icon(self.refresh_button, "refresh", tone="ink", size=15)
        self.refresh_button.setSizePolicy(
            QSizePolicy.Policy.Fixed,
            QSizePolicy.Policy.Fixed,
        )
        self.refresh_button.clicked.connect(self._on_refresh_clicked)
        header_row.addWidget(self.refresh_button, 0, Qt.AlignmentFlag.AlignVCenter)
        root.addLayout(header_row)

        self.combo = QComboBox(self)
        self.combo.setObjectName("certCombo")
        self.combo.setAccessibleName(_("Signing certificate"))
        self.combo.setAccessibleDescription(
            _("Choose the token certificate used to sign the listed PDF files.")
        )
        self.combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.combo.setMinimumContentsLength(10)
        self.combo.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed,
        )
        self.combo.setEnabled(False)
        self.combo.currentIndexChanged.connect(self._on_current_index_changed)
        root.addWidget(self.combo)
        self.certificate_combo = self.combo

        actions_row = QHBoxLayout()
        actions_row.setContentsMargins(0, 0, 0, 0)
        actions_row.setSpacing(6)
        self.import_button = QPushButton(_("Import .p12…"), self)
        self.import_button.setObjectName("ghostButton")
        self.import_button.setToolTip(_("Import a PKCS#12 (.p12/.pfx) certificate file"))
        self.import_button.setAccessibleName(_("Import PKCS#12 certificate"))
        self.import_button.setAccessibleDescription(
            _("Choose a PKCS#12 certificate file and enter its password to sign without a token")
        )
        icons.apply_icon(self.import_button, "key", tone="ink", size=15)
        self.import_button.setSizePolicy(
            QSizePolicy.Policy.Fixed,
            QSizePolicy.Policy.Fixed,
        )
        self.import_button.clicked.connect(self._on_import_clicked)
        actions_row.addWidget(self.import_button)
        actions_row.addStretch(1)
        root.addLayout(actions_row)

        self.recent_container = QWidget(self)
        recent_layout = QHBoxLayout(self.recent_container)
        recent_layout.setContentsMargins(0, 0, 0, 0)
        recent_layout.setSpacing(6)
        self.recent_combo = QComboBox(self.recent_container)
        self.recent_combo.setObjectName("recentP12Combo")
        self.recent_combo.setAccessibleName(_("Recent PKCS#12 profiles"))
        self.recent_combo.setAccessibleDescription(
            _("Choose a remembered PKCS#12 file to unlock and use again")
        )
        self.recent_combo.setSizeAdjustPolicy(
            QComboBox.SizeAdjustPolicy.AdjustToMinimumContentsLengthWithIcon
        )
        self.recent_combo.setMinimumContentsLength(10)
        self.recent_combo.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Fixed,
        )
        self.recent_combo.currentIndexChanged.connect(self._on_recent_index_changed)
        recent_layout.addWidget(self.recent_combo, 1)
        self.recent_remove_button = QToolButton(self.recent_container)
        self.recent_remove_button.setObjectName("recentP12RemoveButton")
        self.recent_remove_button.setToolTip(_("Remove this PKCS#12 profile from the recent list"))
        self.recent_remove_button.setAccessibleName(_("Remove recent PKCS#12 profile"))
        self.recent_remove_button.setAccessibleDescription(
            _("Remove the selected PKCS#12 file from the recent list; the file is not deleted")
        )
        icons.apply_icon(self.recent_remove_button, "trash", tone="muted", size=15)
        self.recent_remove_button.setEnabled(False)
        self.recent_remove_button.clicked.connect(self._on_recent_remove_clicked)
        recent_layout.addWidget(self.recent_remove_button)
        self.recent_container.setVisible(False)
        root.addWidget(self.recent_container)
        self.recent_p12_combo = self.recent_combo
        self.recent_p12_remove_button = self.recent_remove_button

        self.warning_label = QLabel(_("Expiring soon"), self)
        self.warning_label.setObjectName("statusBadge")
        self.warning_label.setProperty("status", "warning")
        self.warning_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.warning_label.setAccessibleName(_("Certificate expiry warning"))
        self.warning_label.setSizePolicy(
            QSizePolicy.Policy.Fixed,
            QSizePolicy.Policy.Fixed,
        )
        self.warning_label.hide()
        root.addWidget(self.warning_label, 0, Qt.AlignmentFlag.AlignLeft)

        self.details_label = QLabel(self._empty_message, self)
        self.details_label.setObjectName("caption")
        self.details_label.setWordWrap(True)
        self.details_label.setTextFormat(Qt.TextFormat.RichText)
        self.details_label.setMinimumWidth(0)
        self.details_label.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Minimum,
        )
        self.details_label.setProperty("role", "details")
        self.details_label.setProperty("warning", False)
        self.details_label.setProperty("error", False)
        self.details_label.setAccessibleName(_("Certificate details"))
        root.addWidget(self.details_label)
        self.details = self.details_label

    def selected_certificate(self) -> CertificateChoice | None:
        """Return the selected CertificateChoice or ``None``."""
        data = self.combo.currentData()
        return data if isinstance(data, CertificateChoice) else None

    def select_by_id(self, pkcs11_id: bytes) -> bool:
        """Select the certificate matching ``pkcs11_id``; return success."""
        for index in range(self.combo.count()):
            data = self.combo.itemData(index)
            if isinstance(data, CertificateChoice) and data.pkcs11_id == pkcs11_id:
                if self.combo.currentIndex() != index:
                    self.combo.setCurrentIndex(index)
                return True
        return False

    def select_by_key(self, key: tuple[str, Path | None, bytes]) -> bool:
        """Select the certificate matching ``(source, p12_path, pkcs11_id)``."""
        for index in range(self.combo.count()):
            data = self.combo.itemData(index)
            if isinstance(data, CertificateChoice) and data.selection_key == key:
                if self.combo.currentIndex() != index:
                    self.combo.setCurrentIndex(index)
                return True
        return False

    def recent_profiles(self) -> list[object]:
        """Return the profiles currently shown in the recent combo."""
        profiles: list[object] = []
        for index in range(self.recent_combo.count()):
            data = self.recent_combo.itemData(index)
            if data is not None:
                profiles.append(data)
        return profiles

    def set_recent_profiles(self, profiles: Sequence[object]) -> None:
        """Populate the optional recent PKCS#12 picker (hidden when empty)."""
        items = list(profiles)
        previous = self.recent_combo.currentData()
        previous_path = getattr(previous, "path", None) if previous is not None else None
        selected_index = 0
        self.recent_combo.blockSignals(True)
        try:
            self.recent_combo.clear()
            if items:
                self.recent_combo.addItem(_("Recent PKCS#12…"), None)
            for profile in items:
                label = str(getattr(profile, "display_name", "") or "")
                if not label:
                    path = getattr(profile, "path", "")
                    name = Path(str(path)).name if path else ""
                    base_label = str(getattr(profile, "label", "") or name or path)
                    label = f"{base_label} ({name})" if name and base_label != name else base_label
                self.recent_combo.addItem(label, profile)
                index = self.recent_combo.count() - 1
                path_text = str(getattr(profile, "path", "") or "")
                fingerprint = str(
                    getattr(profile, "fingerprint", "")
                    or getattr(profile, "fingerprint_sha256", "")
                )
                tooltip = path_text
                if fingerprint:
                    tooltip = f"{path_text}\n{fingerprint[:16]}…" if path_text else fingerprint
                self.recent_combo.setItemData(index, tooltip, Qt.ItemDataRole.ToolTipRole)
                if previous_path is not None and getattr(profile, "path", None) == previous_path:
                    selected_index = index
            if items:
                self.recent_combo.setCurrentIndex(selected_index)
        finally:
            self.recent_combo.blockSignals(False)
        self.recent_remove_button.setEnabled(
            self.selected_recent_profile() is not None if items else False
        )
        self.recent_container.setVisible(bool(items))
        if not items:
            self.recent_combo.setEnabled(False)
        else:
            self.recent_combo.setEnabled(True)

    def selected_recent_profile(self) -> object | None:
        """Currently selected recent profile, or None for the placeholder."""
        data = self.recent_combo.currentData()
        return data if data is not None else None

    def reset_recent_selection(self) -> None:
        """Return the recent picker to its placeholder entry."""
        if self.recent_combo.count() > 0:
            self.recent_combo.setCurrentIndex(0)
        self.recent_remove_button.setEnabled(False)

    def set_recent_enabled(self, enabled: bool) -> None:
        """Enable or disable the recent PKCS#12 picker."""
        self.recent_container.setEnabled(bool(enabled))
        if enabled and self.recent_combo.count() > 1:
            self.recent_combo.setEnabled(True)

    @Slot(int)
    def _on_recent_index_changed(self, _index: int) -> None:
        profile = self.selected_recent_profile()
        self.recent_remove_button.setEnabled(profile is not None)
        if profile is not None:
            self.recent_requested.emit(profile)

    @Slot()
    def _on_recent_remove_clicked(self, _checked: bool = False) -> None:
        profile = self.selected_recent_profile()
        if profile is None:
            return
        self.recent_remove_requested.emit(profile)

    def set_import_enabled(self, enabled: bool) -> None:
        """Enable or disable PKCS#12 import (disabled in dry-run mode)."""
        self._import_enabled = bool(enabled)
        if self._import_enabled:
            self.import_button.setToolTip(_("Import a PKCS#12 (.p12/.pfx) certificate file"))
        else:
            self.import_button.setToolTip(_("PKCS#12 import is unavailable in simulation mode."))
        self._update_import_button()

    def _update_import_button(self) -> None:
        self.import_button.setEnabled(self._import_enabled and not self._loading)

    def set_certificates(
        self,
        certificates: list[CertificateChoice],
    ) -> None:
        """Populate the combo, preserving the current selection key if present."""
        items = list(certificates)
        previous = self.selected_certificate()
        previous_key = previous.selection_key if previous is not None else None

        self._loading = False
        self.refresh_button.setEnabled(True)
        self._update_import_button()
        self._empty_message = _("No certificate loaded")
        self._empty_is_error = False

        self.combo.blockSignals(True)
        try:
            self.combo.clear()
            for certificate in items:
                self.combo.addItem(
                    _format_combo_item(certificate),
                    certificate,
                )
                index = self.combo.count() - 1
                self.combo.setItemData(
                    index,
                    _format_combo_tooltip(certificate),
                    Qt.ItemDataRole.ToolTipRole,
                )
            if items:
                target = 0
                if previous_key is not None:
                    for index in range(self.combo.count()):
                        data = self.combo.itemData(index)
                        if (
                            isinstance(data, CertificateChoice)
                            and data.selection_key == previous_key
                        ):
                            target = index
                            break
                self.combo.setCurrentIndex(target)
            else:
                self.combo.setCurrentIndex(-1)
        finally:
            self.combo.blockSignals(False)

        selected: CertificateChoice | None
        if items:
            self.combo.setEnabled(True)
            selected = self.selected_certificate()
            if selected is not None:
                self._show_certificate_details(selected)
            else:
                self.combo.setEnabled(False)
                self._show_empty(self._empty_message, False)
        else:
            self.combo.setEnabled(False)
            self._show_empty(self._empty_message, False)
            selected = None
        self.selection_changed.emit(selected)

    def set_loading(self, loading: bool, *, message: str | None = None) -> None:
        """Disable controls and announce loading without discarding items."""
        self._loading = loading
        if loading:
            self.combo.setEnabled(False)
            self.combo.setToolTip("")
            self.refresh_button.setEnabled(False)
            self._update_import_button()
            self.status_icon.set_icon("clock", tone="info", size=18)
            loading_text = message or _("Reading certificates from token…")
            self.details_label.setText(escape(loading_text))
            self.details_label.setObjectName("caption")
            self.details_label.setProperty("error", False)
            self.details_label.setProperty("warning", False)
            self.details_label.setAccessibleDescription(
                message or _("Loading certificates from the token")
            )
            _repolish(self.details_label)
            self.warning_label.hide()
            return

        self.refresh_button.setEnabled(True)
        self._update_import_button()
        certificate = self.selected_certificate()
        if certificate is not None:
            self.combo.setEnabled(True)
            self._show_certificate_details(certificate)
        else:
            self.combo.setEnabled(False)
            self._show_empty(self._empty_message, self._empty_is_error)

    def set_empty_state(
        self,
        message: str,
        *,
        is_error: bool = False,
    ) -> None:
        """Clear the combo and show an empty or error message."""
        had_selection = self.selected_certificate() is not None
        self._loading = False
        self._empty_message = message
        self._empty_is_error = is_error
        self.combo.blockSignals(True)
        try:
            self.combo.clear()
            self.combo.setCurrentIndex(-1)
        finally:
            self.combo.blockSignals(False)
        self.combo.setEnabled(False)
        self.refresh_button.setEnabled(True)
        self._update_import_button()
        self._show_empty(message, is_error)
        if had_selection:
            self.selection_changed.emit(None)

    @Slot()
    def _on_refresh_clicked(self, _checked: bool = False) -> None:
        self.refresh_requested.emit()

    @Slot()
    def _on_import_clicked(self, _checked: bool = False) -> None:
        self.import_requested.emit()

    @Slot(int)
    def _on_current_index_changed(self, _index: int) -> None:
        if self._loading:
            return
        certificate = self.selected_certificate()
        if certificate is not None:
            self._show_certificate_details(certificate)
            self.selection_changed.emit(certificate)
        else:
            self.combo.setToolTip("")
            self.selection_changed.emit(None)

    def _show_certificate_details(
        self,
        certificate: CertificateChoice,
    ) -> None:
        warning = certificate.is_expiring_soon or certificate.days_until_expiry <= 0
        self.combo.setToolTip(_format_combo_tooltip(certificate))
        self.details_label.setText(_format_details(certificate))
        self.details_label.setObjectName("caption")
        self.details_label.setProperty("error", False)
        self.details_label.setProperty("warning", warning)
        self.details_label.setAccessibleDescription(
            _("Certificate details for {}").format(certificate.display_name)
        )
        _repolish(self.details_label)
        if warning:
            if certificate.days_until_expiry <= 0:
                self.warning_label.setText(_("Expired"))
                self.status_icon.set_icon("alert-triangle", tone="error", size=18)
            else:
                self.warning_label.setText(_("Expiring soon"))
                self.status_icon.set_icon("alert-triangle", tone="warning", size=18)
            self.warning_label.show()
            _repolish(self.warning_label)
        else:
            self.status_icon.set_icon("shield-check", tone="success", size=18)
            self.warning_label.hide()

    def _show_empty(self, message: str, is_error: bool) -> None:
        self.combo.setToolTip("")
        self.details_label.setText(escape(message))
        self.details_label.setObjectName("errorText" if is_error else "caption")
        self.details_label.setProperty("error", is_error)
        self.details_label.setProperty("warning", False)
        self.details_label.setAccessibleDescription(message)
        if is_error:
            self.status_icon.set_icon("alert-triangle", tone="error", size=18)
        else:
            self.status_icon.set_icon("certificate", tone="muted", size=18)
        _repolish(self.details_label)
        self.warning_label.hide()
