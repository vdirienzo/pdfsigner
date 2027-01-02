"""Preferences dialog for PDFSigner (PySide6).

The dialog edits every user-facing setting in five pages (General, Signature,
Security, Healthcare, Compliance) and persists only the keys it represents via
:mod:`pdfsigner.gui.settings_store`, preserving unrelated configuration.
"""

from __future__ import annotations

import io
import sys
import tomllib
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import hashes
from loguru import logger
from PIL import Image
from PySide6.QtCore import QEvent, QObject, QSize, Qt, Signal
from PySide6.QtGui import QPixmap
from PySide6.QtWidgets import (
    QAbstractButton,
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QFrame,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QStackedWidget,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.config.settings import Settings, get_settings, reload_settings
from pdfsigner.core.certificate.trust_store import TrustStore
from pdfsigner.core.remote.qtsp_presets import QTSP_PRESETS
from pdfsigner.core.security.path_sanitizer import (
    PathTraversalError,
    sanitize_output_suffix,
)
from pdfsigner.core.security.template_validator import validate_template_file
from pdfsigner.core.signature import (
    delete_user_template,
    get_builtin_templates_dir,
    list_all_templates,
    load_template,
    render_preview,
    save_user_template,
)
from pdfsigner.core.signature.template_loader import load_template_from_path
from pdfsigner.core.signer.appearance_defaults import TEXT_STAMP_VALUE
from pdfsigner.gui import icons, settings_store
from pdfsigner.gui import theme as gui_theme
from pdfsigner.gui.components import IconLabel, repolish
from pdfsigner.gui.dialogs.template_editor_dialog import TemplateEditorDialog
from pdfsigner.gui.theme import apply_theme
from pdfsigner.gui.widgets.ui_kit import brand_pixmap
from pdfsigner.i18n import SUPPORTED_LANGUAGES, _

# 27 EU member states + 3 EEA states.
# fmt: off
EU_EEA_TERRITORIES: dict[str, str] = {
    "AT": "Austria", "BE": "Belgium", "BG": "Bulgaria", "HR": "Croatia",
    "CY": "Cyprus", "CZ": "Czechia", "DK": "Denmark", "EE": "Estonia",
    "FI": "Finland", "FR": "France", "DE": "Germany", "GR": "Greece",
    "HU": "Hungary", "IE": "Ireland", "IT": "Italy", "LV": "Latvia",
    "LT": "Lithuania", "LU": "Luxembourg", "MT": "Malta", "NL": "Netherlands",
    "PL": "Poland", "PT": "Portugal", "RO": "Romania", "SK": "Slovakia",
    "SI": "Slovenia", "ES": "Spain", "SE": "Sweden",
    "IS": "Iceland (EEA)", "LI": "Liechtenstein (EEA)", "NO": "Norway (EEA)",
}
# fmt: on


# TSA choices: (label, URL). None marks the "Custom URL" entry.
def tsa_preset_options() -> list[tuple[str, str | None]]:
    """Return timestamp source choices translated for the active language."""
    return [
        (_("Local time (no TSA)"), ""),
        ("FreeTSA (freetsa.org)", "https://freetsa.org/tsr"),
        ("DigiCert", "http://timestamp.digicert.com"),
        ("Sectigo", "http://timestamp.sectigo.com"),
        ("GlobalSign", "http://timestamp.globalsign.com/tsa/r6advanced1"),
        ("Izenpe (Basque Country)", "http://tsa.izenpe.com"),
        (_("Custom URL"), None),
    ]


def theme_options() -> list[tuple[str, str]]:
    """Return theme choices translated for the active language."""
    return [
        (_("System default"), "system"),
        (_("Light"), "light"),
        (_("Dark"), "dark"),
    ]


def page_options() -> list[tuple[str, str]]:
    """Return default page choices translated for the active language."""
    return [
        (_("Last page"), "last"),
        (_("First page"), "first"),
        (_("All pages"), "all"),
    ]


def qr_position_options() -> list[tuple[str, str]]:
    """Return QR position choices translated for the active language."""
    return [
        (_("Left side"), "left"),
        (_("Right side"), "right"),
    ]


def revocation_mode_options() -> list[tuple[str, str]]:
    """Return validation revocation mode choices translated for the active language."""
    return [
        (_("Soft fail"), "soft-fail"),
        (_("Hard fail"), "hard-fail"),
        (_("Require"), "require"),
    ]


def encryption_options() -> list[tuple[str, str]]:
    """Return encryption strength choices translated for the active language."""
    return [
        ("AES-128", "aes128"),
        (_("AES-256 (Recommended)"), "aes256"),
    ]


def eidas_validation_modes() -> list[tuple[str, str]]:
    """Return eIDAS validation mode choices translated for the active language."""
    return [
        (_("EU Trusted List"), "eutl"),
        (_("Custom"), "custom"),
        (_("Offline"), "offline"),
    ]


def seal_types() -> list[tuple[str, str]]:
    """Return electronic seal type choices translated for the active language."""
    return [
        (_("Basic"), "basic"),
        (_("Advanced"), "advanced"),
        (_("Qualified"), "qualified"),
    ]


def seal_appearances() -> list[tuple[str, str]]:
    """Return electronic seal appearance choices translated for the active language."""
    return [
        (_("Invisible"), "invisible"),
        (_("Stamp"), "stamp"),
        (_("Banner"), "banner"),
        (_("Logo"), "logo"),
    ]


_LOG_LEVEL_OPTIONS: list[str] = ["DEBUG", "INFO", "WARNING", "ERROR"]

_NAV_ICONS: tuple[str, ...] = ("settings", "pen", "shield", "shield-check", "globe")

_ORIGINAL_RELOAD_SETTINGS = reload_settings
_ORIGINAL_APPLY_THEME = apply_theme


@dataclass
class _SearchEntry:
    page_index: int
    widget: QWidget
    group: QGroupBox | None
    label_text: str = ""
    tooltip: str = ""
    control: QWidget | None = None


def _normalize_search_text(text: str) -> str:
    """Normalize text for case- and diacritic-insensitive search."""
    decomposed = unicodedata.normalize("NFKD", text.casefold())
    return "".join(ch for ch in decomposed if not unicodedata.combining(ch))


def _collect_widget_text(widget: QWidget) -> str:
    """Collect visible/searchable text from a widget and its descendants."""
    parts: list[str] = []
    for item in (widget, *widget.findChildren(QWidget)):
        tooltip = item.toolTip()
        if tooltip:
            parts.append(tooltip)
        if isinstance(item, QCheckBox):
            parts.append(item.text())
        elif isinstance(item, QLabel):
            parts.append(item.text())
        elif isinstance(item, QLineEdit):
            parts.append(item.text())
            parts.append(item.placeholderText())
        elif isinstance(item, QPlainTextEdit):
            parts.append(item.toPlainText())
            parts.append(item.placeholderText())
        elif isinstance(item, QComboBox):
            parts.append(item.currentText())
            parts.extend(item.itemText(index) for index in range(item.count()))
        elif isinstance(item, QSpinBox):
            parts.append(item.suffix())
        elif isinstance(item, QAbstractButton):
            parts.append(item.text())
    return " ".join(part for part in parts if part)


def _pil_to_pixmap(image: Image.Image) -> QPixmap:
    """Convert a PIL image into a QPixmap via PNG bytes."""
    buffer = io.BytesIO()
    image.save(buffer, format="PNG")
    pixmap = QPixmap()
    pixmap.loadFromData(buffer.getvalue(), "PNG")
    return pixmap


def _select_combo_data(combo: QComboBox, value: object) -> None:
    """Select the item whose data equals value, blocking signals while doing so."""
    blocked = combo.blockSignals(True)
    try:
        index = combo.findData(value)
        if index >= 0:
            combo.setCurrentIndex(index)
    finally:
        combo.blockSignals(blocked)


def _tsa_preset_index(url: str) -> int:
    if not url:
        return 0
    options = tsa_preset_options()
    for index, (_label, preset_url) in enumerate(options):
        if preset_url and preset_url == url:
            return index
    return len(options) - 1


def parse_archive_tsa_urls(text: str) -> list[str]:
    """Parse multiline/comma-separated fallback archive TSA URLs."""
    urls: list[str] = []
    for chunk in str(text or "").replace(",", "\n").splitlines():
        url = chunk.strip()
        if url and url not in urls:
            urls.append(url)
    return urls


def _default_settings_values() -> dict[str, Any]:
    """Return pure field defaults without reading any config file or environment."""
    return {
        name: field_info.get_default(call_default_factory=True)
        for name, field_info in Settings.model_fields.items()
    }


def _load_initial_settings(config_path: Path | None) -> Settings:
    """Load settings from ``config_path`` when it exists, else the global singleton."""
    if config_path is not None and config_path.exists():
        try:
            data = tomllib.loads(config_path.read_text(encoding="utf-8"))
            values = _default_settings_values()
            file_values = {
                key: value for key, value in data.items() if key in Settings.model_fields
            }
            values.update(file_values)
            if file_values.get("revocation_check_enabled"):
                if "validation_allow_network" not in file_values:
                    values["validation_allow_network"] = True
                if "validation_revocation_mode" not in file_values:
                    values["validation_revocation_mode"] = "hard-fail"
                if "validation_network_timeout" not in file_values:
                    values["validation_network_timeout"] = file_values.get(
                        "revocation_check_timeout",
                        values.get("validation_network_timeout", 10),
                    )
            return Settings(**values)
        except Exception as exc:
            logger.debug(f"Could not load settings from {config_path}: {exc}")
    return get_settings()


class SettingsDialog(QDialog):
    """Modal preferences dialog with five pages and explicit Save/Apply."""

    settings_saved = Signal(object)

    def __init__(
        self,
        parent: QWidget | None = None,
        config_path: Path | None = None,
    ) -> None:
        super().__init__(parent)
        self._config_path = Path(config_path) if config_path is not None else None
        self.settings = _load_initial_settings(self._config_path)
        custom_ca_dir = str(getattr(self.settings, "validation_custom_ca_dir", "") or "").strip()
        self._trust_store = TrustStore(
            custom_ca_dir=Path(custom_ca_dir).expanduser() if custom_ca_dir else None
        )
        self._template_editor: TemplateEditorDialog | None = None
        self._template_choices: list[str] = []
        self._template_sources: dict[str, str] = {}
        self._qtsp_preset_keys: list[str] = list(QTSP_PRESETS.keys())
        self.eidas_territory_checks: dict[str, QCheckBox] = {}
        self._search_entries: list[_SearchEntry] = []
        self._search_groups: list[QGroupBox] = []
        self._active_page_index = 0
        self._setting_widgets: dict[str, QWidget] = {}
        self._page_keys: list[tuple[str, ...]] = []
        self._initial_state: tuple[dict[str, Any], tuple[Any, ...]] | None = None
        self._previewed_theme: str | None = None
        self._applied_theme = str(self.settings.theme)
        self._syncing_signature_controls = True

        self.setModal(True)
        self.resize(900, 640)
        self.setMinimumSize(760, 540)
        self.setWindowTitle(_("Settings"))
        self.setAccessibleName(_("Settings"))
        self.setAccessibleDescription(
            _("Configure token, signing defaults, security and compliance")
        )

        self._build_ui()
        self._build_setting_index()
        self._connect_signals()
        self._connect_dirty_tracking()
        initial_template = self.settings.signature_template or ""
        if initial_template == TEXT_STAMP_VALUE:
            initial_template = ""
        self._refresh_templates(select_name=initial_template)
        self._update_territories_label()
        self._update_dependencies()
        self._update_signature_helper()
        self._syncing_signature_controls = False
        self._apply_search("")
        self._initial_state = self._snapshot_state()
        self._update_dirty_state()

    # ------------------------------------------------------------------
    # Generic layout helpers
    # ------------------------------------------------------------------
    @staticmethod
    def _page_layout(page: QWidget, title: str, subtitle: str) -> QVBoxLayout:
        layout = QVBoxLayout(page)
        layout.setContentsMargins(2, 2, 10, 10)
        layout.setSpacing(12)

        header = QVBoxLayout()
        header.setContentsMargins(0, 0, 0, 0)
        header.setSpacing(2)
        title_label = QLabel(title, page)
        title_label.setObjectName("dialogTitle")
        subtitle_label = QLabel(subtitle, page)
        subtitle_label.setObjectName("dialogSubtitle")
        subtitle_label.setWordWrap(True)
        header.addWidget(title_label)
        header.addWidget(subtitle_label)
        layout.addLayout(header)
        return layout

    @staticmethod
    def _form_group(title: str, object_name: str) -> tuple[QGroupBox, QFormLayout]:
        group = QGroupBox(title)
        group.setObjectName(object_name)
        group.setAccessibleName(title)
        form = QFormLayout(group)
        # QSS padding on QGroupBox already reserves room for the title.
        form.setContentsMargins(0, 0, 0, 0)
        form.setHorizontalSpacing(14)
        form.setVerticalSpacing(0)
        form.setLabelAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        form.setFieldGrowthPolicy(QFormLayout.FieldGrowthPolicy.AllNonFixedFieldsGrow)
        form.setRowWrapPolicy(QFormLayout.RowWrapPolicy.WrapLongRows)
        return group, form

    @staticmethod
    def _box_group(title: str, object_name: str) -> tuple[QGroupBox, QVBoxLayout]:
        group = QGroupBox(title)
        group.setObjectName(object_name)
        group.setAccessibleName(title)
        layout = QVBoxLayout(group)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)
        return group, layout

    @staticmethod
    def _find_buddy_control(widget: QWidget) -> QWidget | None:
        if isinstance(widget, (QLineEdit, QPlainTextEdit, QComboBox, QSpinBox, QCheckBox)):
            return widget
        for widget_type in (QLineEdit, QPlainTextEdit, QComboBox, QSpinBox, QCheckBox):
            found = widget.findChild(widget_type)
            if found is not None:
                return found
        return None

    @staticmethod
    def _tune_row_control(widget: QWidget) -> None:
        if isinstance(widget, QLineEdit):
            widget.setMinimumWidth(240)
        elif isinstance(widget, QPlainTextEdit):
            widget.setMinimumWidth(260)
            widget.setMinimumHeight(64)
            widget.setMaximumHeight(88)
        elif isinstance(widget, QComboBox):
            widget.setMinimumWidth(190)
        elif isinstance(widget, QSpinBox):
            widget.setMinimumWidth(130)
        else:
            for widget_type, width in (
                (QLineEdit, 220),
                (QPlainTextEdit, 260),
                (QComboBox, 190),
            ):
                child = widget.findChild(widget_type)
                if child is not None:
                    child.setMinimumWidth(width)
                    return

    @staticmethod
    def _group_of_form(form: QFormLayout) -> QGroupBox | None:
        parent = form.parentWidget()
        return parent if isinstance(parent, QGroupBox) else None

    def _register_search_entry(
        self,
        widget: QWidget,
        group: QGroupBox | None,
        *,
        label_text: str = "",
        tooltip: str = "",
        control: QWidget | None = None,
    ) -> None:
        if group is not None and group not in self._search_groups:
            self._search_groups.append(group)
        self._search_entries.append(
            _SearchEntry(
                page_index=self._active_page_index,
                widget=widget,
                group=group,
                label_text=label_text,
                tooltip=tooltip,
                control=control,
            )
        )

    def _register_group_entry(self, group: QGroupBox) -> None:
        if group not in self._search_groups:
            self._search_groups.append(group)
        self._search_entries.append(
            _SearchEntry(
                page_index=self._active_page_index,
                widget=group,
                group=group,
                label_text=group.title(),
            )
        )

    def _add_row(
        self,
        form: QFormLayout,
        label_text: str,
        widget: QWidget,
        tooltip: str | None = None,
    ) -> QWidget:
        group = self._group_of_form(form)
        wrapper = QWidget()
        wrapper.setObjectName("settingRow")
        row_layout = QHBoxLayout(wrapper)
        row_layout.setContentsMargins(0, 8, 0, 8)
        row_layout.setSpacing(16)

        label = QLabel(label_text)
        label.setObjectName("fieldLabel")
        label.setWordWrap(True)
        if tooltip:
            label.setToolTip(tooltip)
            widget.setToolTip(tooltip)
        text_layout = QVBoxLayout()
        text_layout.setContentsMargins(0, 0, 0, 0)
        text_layout.setSpacing(2)
        text_layout.addWidget(label)
        if tooltip:
            help_label = QLabel(tooltip)
            help_label.setObjectName("settingHelp")
            help_label.setWordWrap(True)
            text_layout.addWidget(help_label)
        row_layout.addLayout(text_layout, 1)

        buddy = self._find_buddy_control(widget)
        if buddy is not None:
            label.setBuddy(buddy)
            if not buddy.accessibleName():
                buddy.setAccessibleName(label_text)
        self._tune_row_control(widget)
        row_layout.addWidget(widget, 0, Qt.AlignmentFlag.AlignVCenter)

        form.addRow(wrapper)
        self._register_search_entry(
            wrapper,
            group,
            label_text=label_text,
            tooltip=tooltip or "",
            control=widget,
        )
        return wrapper

    def _add_check(
        self,
        form: QFormLayout,
        checkbox: QCheckBox,
        tooltip: str | None = None,
    ) -> QWidget:
        group = self._group_of_form(form)
        if tooltip:
            checkbox.setToolTip(tooltip)
        wrapper = QWidget()
        wrapper.setObjectName("settingRow")
        layout = QVBoxLayout(wrapper)
        layout.setContentsMargins(0, 8, 0, 8)
        layout.setSpacing(2)
        layout.addWidget(checkbox)
        if tooltip:
            help_label = QLabel(tooltip)
            help_label.setObjectName("settingHelp")
            help_label.setWordWrap(True)
            layout.addWidget(help_label)
        form.addRow(wrapper)
        self._register_search_entry(
            wrapper,
            group,
            label_text=checkbox.text(),
            tooltip=tooltip or "",
            control=checkbox,
        )
        return wrapper

    @staticmethod
    def _make_spin(
        minimum: int,
        maximum: int,
        value: int,
        *,
        step: int = 1,
        suffix: str | None = None,
        object_name: str | None = None,
    ) -> QSpinBox:
        spin = QSpinBox()
        spin.setRange(minimum, maximum)
        spin.setSingleStep(step)
        spin.setValue(value)
        if suffix:
            spin.setSuffix(suffix)
        if object_name:
            spin.setObjectName(object_name)
        return spin

    @staticmethod
    def _make_combo(
        options: list[tuple[str, Any]],
        current: Any,
    ) -> QComboBox:
        combo = QComboBox()
        for label, value in options:
            combo.addItem(label, value)
        _select_combo_data(combo, current)
        return combo

    @staticmethod
    def _path_row(edit: QLineEdit, button: QPushButton) -> QWidget:
        container = QWidget()
        layout = QHBoxLayout(container)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)
        layout.addWidget(edit, 1)
        button.setAutoDefault(False)
        layout.addWidget(button)
        return container

    @staticmethod
    def _combo_value(combo: QComboBox, fallback: str = "") -> str:
        value = combo.currentData()
        if value is None:
            return fallback
        return str(value)

    # ------------------------------------------------------------------
    # Dialog shell
    # ------------------------------------------------------------------
    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(16, 16, 16, 12)
        root.setSpacing(10)

        content = QHBoxLayout()
        content.setContentsMargins(0, 0, 0, 0)
        content.setSpacing(16)

        self.sidebar = QFrame(self)
        self.sidebar.setObjectName("settingsSidebar")
        self.sidebar.setFixedWidth(190)
        self.sidebar.setAccessibleName(_("Settings sidebar"))
        sidebar_layout = QVBoxLayout(self.sidebar)
        sidebar_layout.setContentsMargins(12, 12, 12, 12)
        sidebar_layout.setSpacing(12)

        brand_row = QHBoxLayout()
        brand_row.setContentsMargins(0, 0, 0, 0)
        brand_row.setSpacing(8)
        self.brand_tile = QLabel(self.sidebar)
        self.brand_tile.setObjectName("brandTile")
        self.brand_tile.setFixedSize(36, 36)
        self.brand_tile.setAlignment(Qt.AlignmentFlag.AlignCenter)
        brand = brand_pixmap(24)
        if not brand.isNull():
            self.brand_tile.setPixmap(brand)
        self.brand_tile.setAccessibleName("PDFSigner")
        brand_row.addWidget(self.brand_tile, 0, Qt.AlignmentFlag.AlignVCenter)
        brand_title = QLabel(_("Settings"), self.sidebar)
        brand_title.setObjectName("dialogTitle")
        brand_row.addWidget(brand_title, 1, Qt.AlignmentFlag.AlignVCenter)
        sidebar_layout.addLayout(brand_row)

        sidebar_caption = QLabel(
            _("Token, signing, security and compliance"),
            self.sidebar,
        )
        sidebar_caption.setObjectName("caption")
        sidebar_caption.setWordWrap(True)
        sidebar_layout.addWidget(sidebar_caption)

        self.search_edit = QLineEdit(self.sidebar)
        self.search_edit.setObjectName("settingsSearch")
        self.search_edit.setPlaceholderText(_("Search settings"))
        self.search_edit.setAccessibleName(_("Search settings"))
        self.search_edit.setAccessibleDescription(_("Filter settings by name or description"))
        self.search_edit.setClearButtonEnabled(True)
        self.search_action = self.search_edit.addAction(
            icons.icon("search", tone="muted", size=16),
            QLineEdit.ActionPosition.LeadingPosition,
        )
        clear_button = self.search_edit.findChild(QToolButton)
        if clear_button is not None:
            clear_button.setAccessibleName(_("Clear search"))
        for line_button in self.search_edit.findChildren(QToolButton):
            if not line_button.accessibleName():
                line_button.setAccessibleName(_("Search settings"))
        sidebar_layout.addWidget(self.search_edit)

        self.nav_list = QListWidget(self.sidebar)
        self.nav_list.setObjectName("navList")
        self.nav_list.setSpacing(2)
        self.nav_list.setIconSize(QSize(18, 18))
        self.nav_list.setAccessibleName(_("Settings sections"))
        self.nav_list.setAccessibleDescription(_("Choose a category to edit"))
        sidebar_layout.addWidget(self.nav_list, 1)

        content.addWidget(self.sidebar)

        self.stack = QStackedWidget(self)
        self.stack.setAccessibleName(_("Settings pages"))
        content.addWidget(self.stack, 1)

        page_builders = [
            (_("General"), self._build_general_page),
            (_("Signature"), self._build_signature_page),
            (_("Security"), self._build_security_page),
            (_("Healthcare"), self._build_healthcare_page),
            (_("Compliance"), self._build_compliance_page),
        ]
        for index, (title, builder) in enumerate(page_builders):
            self._active_page_index = index
            page = builder()
            item = QListWidgetItem(
                icons.icon(_NAV_ICONS[index], tone="muted", size=18),
                title,
            )
            self.nav_list.addItem(item)
            scroll = QScrollArea(self)
            scroll.setWidgetResizable(True)
            scroll.setFrameShape(QFrame.Shape.NoFrame)
            scroll.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
            scroll.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
            scroll.setAccessibleName(_("{} settings").format(title))
            page.setAccessibleName(_("{} settings").format(title))
            scroll.setWidget(page)
            self.stack.addWidget(scroll)

        self.no_results_container = QFrame(self.stack)
        self.no_results_container.setObjectName("emptyState")
        self.no_results_container.setAccessibleName(_("No settings match your search"))
        no_results_layout = QVBoxLayout(self.no_results_container)
        no_results_layout.setContentsMargins(24, 24, 24, 24)
        no_results_layout.setSpacing(8)
        no_results_layout.addStretch(1)
        no_results_layout.addWidget(
            IconLabel(
                "search",
                tone="muted",
                size=32,
                parent=self.no_results_container,
            ),
            0,
            Qt.AlignmentFlag.AlignHCenter,
        )
        self.no_results_label = QLabel(
            _("No settings match your search"),
            self.no_results_container,
        )
        self.no_results_label.setObjectName("sectionTitle")
        self.no_results_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.no_results_label.setWordWrap(True)
        no_results_layout.addWidget(self.no_results_label)
        no_results_hint = QLabel(
            _("Try a different search or clear the search field."),
            self.no_results_container,
        )
        no_results_hint.setObjectName("caption")
        no_results_hint.setAlignment(Qt.AlignmentFlag.AlignCenter)
        no_results_hint.setWordWrap(True)
        no_results_layout.addWidget(no_results_hint)
        no_results_layout.addStretch(1)
        self.no_results_container.hide()
        self.no_results_page = self.no_results_container
        self.stack.installEventFilter(self)

        self.nav_list.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.nav_list.setCurrentRow(0)

        root.addLayout(content, 1)

        self.footer = QFrame(self)
        self.footer.setObjectName("settingsFooter")
        footer_layout = QHBoxLayout(self.footer)
        footer_layout.setContentsMargins(4, 10, 4, 0)
        footer_layout.setSpacing(8)

        self.reset_button = QPushButton(_("Restore defaults"), self.footer)
        self.reset_button.setObjectName("ghostButton")
        self.reset_button.setAutoDefault(False)
        self.reset_button.setToolTip(_("Reset the current page to default values"))
        self.reset_button.setAccessibleDescription(_("Reset the current page to default values"))
        icons.apply_icon(self.reset_button, "refresh", tone="ink", size=16)
        footer_layout.addWidget(self.reset_button)

        self.status_label = QLabel("", self.footer)
        self.status_label.setObjectName("caption")
        self.status_label.setAccessibleName(_("Status"))
        self.status_label.setWordWrap(True)
        footer_layout.addWidget(self.status_label, 1)

        self.dirty_label = QLabel(_("Unsaved changes"), self.footer)
        self.dirty_label.setObjectName("caption")
        self.dirty_label.setVisible(False)
        footer_layout.addWidget(self.dirty_label)

        self.cancel_button = QPushButton(_("Cancel"), self.footer)
        self.cancel_button.setObjectName("ghostButton")
        self.cancel_button.setAutoDefault(False)
        self.cancel_button.setAccessibleDescription(_("Discard changes and close"))
        self.cancel_button.clicked.connect(self.reject)
        footer_layout.addWidget(self.cancel_button)

        self.apply_button = QPushButton(_("Apply"), self.footer)
        self.apply_button.setAutoDefault(False)
        self.apply_button.setAccessibleDescription(_("Save settings without closing"))
        self.apply_button.clicked.connect(self._on_apply_clicked)
        footer_layout.addWidget(self.apply_button)

        self.save_button = QPushButton(_("Save"), self.footer)
        self.save_button.setObjectName("primaryButton")
        self.save_button.setDefault(True)
        self.save_button.setAccessibleDescription(_("Save settings and close"))
        self.save_button.clicked.connect(self._on_save_clicked)
        footer_layout.addWidget(self.save_button)

        root.addWidget(self.footer)
        self.setTabOrder(self.reset_button, self.cancel_button)
        self.setTabOrder(self.cancel_button, self.apply_button)
        self.setTabOrder(self.apply_button, self.save_button)

    # ------------------------------------------------------------------
    # General page
    # ------------------------------------------------------------------
    def _build_general_page(self) -> QWidget:
        page = QWidget()
        layout = self._page_layout(
            page, _("General"), _("Token, timestamp and application behavior")
        )
        settings = self.settings

        nss_group, nss_form = self._form_group(_("USB Token"), "nssGroup")
        self.nss_path_edit = QLineEdit(str(settings.nss_db_path))
        self.nss_path_edit.setObjectName("nssPathEdit")
        self.nss_path_edit.setAccessibleName(_("NSS database path"))
        self.nss_browse_button = QPushButton(_("Browse..."))
        self.nss_browse_button.setToolTip(_("Browse for the NSS database folder"))
        self.nss_browse_button.setAccessibleDescription(_("Browse for the NSS database folder"))
        icons.apply_icon(self.nss_browse_button, "folder", tone="ink", size=16)
        self._add_row(
            nss_form,
            _("NSS database path"),
            self._path_row(self.nss_path_edit, self.nss_browse_button),
            _("Path to NSS database directory"),
        )
        layout.addWidget(nss_group)

        tsa_group, tsa_form = self._form_group(_("Timestamp Server (TSA)"), "tsaGroup")
        self.tsa_preset_combo = QComboBox()
        self.tsa_preset_combo.setObjectName("tsaPresetCombo")
        self.tsa_preset_combo.setAccessibleName(_("Timestamp source"))
        for label, url in tsa_preset_options():
            self.tsa_preset_combo.addItem(label, url)
        self.tsa_preset_combo.setCurrentIndex(_tsa_preset_index(settings.tsa_url or ""))
        self._add_row(
            tsa_form,
            _("Timestamp source"),
            self.tsa_preset_combo,
            _("Local time or external TSA server"),
        )
        self.tsa_url_edit = QLineEdit(settings.tsa_url or "")
        self.tsa_url_edit.setObjectName("tsaUrlEdit")
        self._add_row(tsa_form, _("TSA URL"), self.tsa_url_edit, _("Timestamp server URL"))
        self.tsa_username_edit = QLineEdit(settings.tsa_username or "")
        self.tsa_username_edit.setObjectName("tsaUsernameEdit")
        self._add_row(
            tsa_form,
            _("TSA username"),
            self.tsa_username_edit,
            _("Optional username for TSA authentication"),
        )
        self.tsa_password_edit = QLineEdit(
            settings.tsa_password.get_secret_value() if settings.tsa_password else ""
        )
        self.tsa_password_edit.setObjectName("tsaPasswordEdit")
        self.tsa_password_edit.setEchoMode(QLineEdit.EchoMode.Password)
        self.tsa_password_edit.setAccessibleName(_("TSA password"))
        self.tsa_password_toggle = QToolButton()
        self.tsa_password_toggle.setObjectName("tsaPasswordToggle")
        self.tsa_password_toggle.setToolTip(_("Show or hide TSA password"))
        self.tsa_password_toggle.setAccessibleName(_("Show or hide TSA password"))
        self.tsa_password_toggle.setCheckable(True)
        icons.apply_icon(self.tsa_password_toggle, "eye", tone="muted", size=18)
        password_row = QWidget()
        password_layout = QHBoxLayout(password_row)
        password_layout.setContentsMargins(0, 0, 0, 0)
        password_layout.setSpacing(6)
        password_layout.addWidget(self.tsa_password_edit, 1)
        password_layout.addWidget(self.tsa_password_toggle)
        self._add_row(
            tsa_form,
            _("TSA password"),
            password_row,
            _("Optional password for TSA authentication"),
        )
        layout.addWidget(tsa_group)

        appearance_group, appearance_form = self._form_group(
            _("Appearance and Behavior"), "appearanceGroup"
        )
        self.theme_combo = self._make_combo(theme_options(), settings.theme)
        self.theme_combo.setObjectName("themeCombo")
        self._add_row(appearance_form, _("Theme"), self.theme_combo)
        language_options: list[tuple[str, str]] = [(_("System default"), "")]
        language_options.extend((label, code) for code, label in SUPPORTED_LANGUAGES.items())
        self.language_combo = self._make_combo(language_options, settings.language or "")
        self.language_combo.setObjectName("languageCombo")
        language_row = QWidget()
        language_layout = QVBoxLayout(language_row)
        language_layout.setContentsMargins(0, 0, 0, 0)
        language_layout.setSpacing(2)
        language_layout.addWidget(self.language_combo)
        self.language_restart_label = QLabel(_("Restart required for language changes"))
        self.language_restart_label.setObjectName("caption")
        language_layout.addWidget(self.language_restart_label)
        self._add_row(appearance_form, _("Language"), language_row)
        self.log_level_combo = self._make_combo(
            [(level, level) for level in _LOG_LEVEL_OPTIONS], settings.log_level
        )
        self.log_level_combo.setObjectName("logLevelCombo")
        self._add_row(appearance_form, _("Log level"), self.log_level_combo)

        self.recent_files_check = QCheckBox(_("Track recent files"))
        self.recent_files_check.setObjectName("recentFilesCheck")
        self.recent_files_check.setChecked(settings.recent_files_enabled)
        self._add_check(appearance_form, self.recent_files_check)
        self.recent_files_limit_spin = self._make_spin(
            5, 50, settings.recent_files_limit, step=1, object_name="recentFilesLimitSpin"
        )
        self._add_row(
            appearance_form,
            _("Recent files limit"),
            self.recent_files_limit_spin,
            _("Maximum number of recent files (5-50)"),
        )
        self.notifications_check = QCheckBox(_("Show system notifications"))
        self.notifications_check.setObjectName("notificationsCheck")
        self.notifications_check.setChecked(settings.system_notifications_enabled)
        self._add_check(appearance_form, self.notifications_check)
        layout.addWidget(appearance_group)

        mode_group, mode_layout = self._box_group(_("Mode"), "modeGroup")
        state = _("enabled") if settings.dry_run else _("disabled")
        self.dry_run_label = QLabel(
            f"{_('Dry-run')}: {state}. {_('Dry-run is controlled by PDFSIGNER_DRY_RUN')}"
        )
        self.dry_run_label.setObjectName("muted")
        self.dry_run_label.setWordWrap(True)
        mode_layout.addWidget(self.dry_run_label)
        layout.addWidget(mode_group)
        self._register_group_entry(mode_group)

        layout.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Signature page
    # ------------------------------------------------------------------
    def _build_signature_page(self) -> QWidget:
        page = QWidget()
        layout = self._page_layout(
            page, _("Signature"), _("Template, visible stamp and metadata defaults")
        )
        settings = self.settings

        template_group, template_layout = self._box_group(
            _("Signature Template"), "signatureTemplateGroup"
        )
        template_hint = QLabel(_("Choose a visual style for the signature stamp"))
        template_hint.setObjectName("caption")
        template_hint.setWordWrap(True)
        self.template_hint = template_hint
        template_layout.addWidget(template_hint)

        self.template_combo = QComboBox()
        self.template_combo.setObjectName("templateCombo")
        self.template_combo.setAccessibleName(_("Signature template"))
        self.template_combo.setAccessibleDescription(_("Select the visual stamp template"))
        template_layout.addWidget(self.template_combo)

        buttons_row = QHBoxLayout()
        buttons_row.setContentsMargins(0, 0, 0, 0)
        buttons_row.setSpacing(6)
        self.import_template_button = QPushButton(_("Import JSON"))
        self.import_template_button.setObjectName("ghostButton")
        self.import_template_button.setToolTip(_("Import a template from a JSON file"))
        self.import_template_button.setAccessibleDescription(
            _("Import a template from a JSON file")
        )
        icons.apply_icon(self.import_template_button, "add", tone="ink", size=16)
        self.create_template_button = QPushButton(_("Create"))
        self.create_template_button.setToolTip(_("Create a custom template"))
        self.create_template_button.setAccessibleDescription(_("Create a custom template"))
        icons.apply_icon(self.create_template_button, "pen", tone="ink", size=16)
        self.edit_template_button = QPushButton(_("Edit"))
        self.edit_template_button.setObjectName("ghostButton")
        self.edit_template_button.setToolTip(_("Edit the selected template"))
        self.edit_template_button.setAccessibleDescription(_("Edit the selected template"))
        icons.apply_icon(self.edit_template_button, "pen", tone="ink", size=16)
        self.delete_template_button = QPushButton(_("Delete"))
        self.delete_template_button.setObjectName("dangerButton")
        self.delete_template_button.setToolTip(_("Delete the selected template"))
        self.delete_template_button.setAccessibleDescription(_("Delete the selected template"))
        icons.apply_icon(self.delete_template_button, "trash", tone="error", size=16)
        for button in (
            self.import_template_button,
            self.create_template_button,
            self.edit_template_button,
        ):
            button.setAutoDefault(False)
            buttons_row.addWidget(button)
        buttons_row.addStretch(1)
        self.delete_template_button.setAutoDefault(False)
        buttons_row.addWidget(self.delete_template_button)
        template_layout.addLayout(buttons_row)

        self.template_status_label = QLabel("")
        self.template_status_label.setObjectName("caption")
        self.template_status_label.setWordWrap(True)
        template_layout.addWidget(self.template_status_label)

        self.preview_card = QFrame(template_group)
        self.preview_card.setObjectName("previewCard")
        preview_layout = QVBoxLayout(self.preview_card)
        preview_layout.setContentsMargins(0, 0, 0, 0)
        preview_layout.setSpacing(0)
        self.template_preview_label = QLabel(_("Text-only signature stamp"), self.preview_card)
        self.template_preview_label.setObjectName("templatePreviewLabel")
        self.template_preview_label.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.template_preview_label.setWordWrap(True)
        self.template_preview_label.setFixedHeight(142)
        self.template_preview_label.setAccessibleName(_("Signature template preview"))
        self.template_preview_label.setAccessibleDescription(
            _("Preview of the selected signature template")
        )
        preview_layout.addWidget(self.template_preview_label)
        template_layout.addWidget(self.preview_card)
        layout.addWidget(template_group)
        self._register_group_entry(template_group)

        visible_group, visible_form = self._form_group(
            _("Visible Signature"), "visibleSignatureGroup"
        )
        self.default_visible_check = QCheckBox(_("Visible signature by default"))
        self.default_visible_check.setObjectName("defaultVisibleCheck")
        self.default_visible_check.setChecked(settings.default_visible)
        self.default_visible_check.setAccessibleDescription(
            _(
                "Master switch for visible signatures. When disabled, the selected "
                "stamp style is not rendered."
            )
        )
        self._add_check(visible_form, self.default_visible_check)

        self.page_combo = self._make_combo(page_options(), settings.default_page)
        self.page_combo.setObjectName("pageCombo")
        self._add_row(visible_form, _("Default page"), self.page_combo)

        self.signature_width_spin = self._make_spin(
            20, 100, settings.signature_width_mm, object_name="signatureWidthSpin"
        )
        self._add_row(visible_form, _("Width (mm)"), self.signature_width_spin)
        self.signature_height_spin = self._make_spin(
            10, 50, settings.signature_height_mm, object_name="signatureHeightSpin"
        )
        self._add_row(visible_form, _("Height (mm)"), self.signature_height_spin)

        self.qr_enabled_check = QCheckBox(_("Include QR verification code"))
        self.qr_enabled_check.setObjectName("qrEnabledCheck")
        self.qr_enabled_check.setChecked(settings.qr_enabled)
        self._add_check(visible_form, self.qr_enabled_check)
        self.qr_position_combo = self._make_combo(qr_position_options(), settings.qr_position)
        self.qr_position_combo.setObjectName("qrPositionCombo")
        self._add_row(visible_form, _("QR position"), self.qr_position_combo)

        self.signature_image_edit = QLineEdit(
            str(settings.signature_image_path) if settings.signature_image_path else ""
        )
        self.signature_image_edit.setObjectName("signatureImageEdit")
        self.signature_image_edit.setPlaceholderText(_("Optional PNG/JPG signature image"))
        self.signature_image_browse_button = QPushButton(_("Browse..."))
        icons.apply_icon(self.signature_image_browse_button, "folder", tone="ink", size=16)
        self._add_row(
            visible_form,
            _("Signature image"),
            self._path_row(self.signature_image_edit, self.signature_image_browse_button),
        )
        layout.addWidget(visible_group)

        metadata_group, metadata_form = self._form_group(
            _("Signature Metadata"), "signatureMetadataGroup"
        )
        self.signature_reason_edit = QLineEdit(settings.default_signature_reason)
        self.signature_reason_edit.setObjectName("signatureReasonEdit")
        self._add_row(metadata_form, _("Default reason"), self.signature_reason_edit)
        self.signature_location_edit = QLineEdit(settings.default_signature_location)
        self.signature_location_edit.setObjectName("signatureLocationEdit")
        self._add_row(metadata_form, _("Default location"), self.signature_location_edit)
        self.signature_contact_edit = QLineEdit(settings.default_signature_contact)
        self.signature_contact_edit.setObjectName("signatureContactEdit")
        self._add_row(metadata_form, _("Default contact"), self.signature_contact_edit)
        layout.addWidget(metadata_group)

        output_group, output_form = self._form_group(_("Output"), "outputGroup")
        self.output_suffix_edit = QLineEdit(settings.output_suffix)
        self.output_suffix_edit.setObjectName("outputSuffixEdit")
        self._add_row(
            output_form,
            _("Suffix for signed files"),
            self.output_suffix_edit,
            _("Suffix added to signed file names"),
        )
        self.output_overwrite_check = QCheckBox(_("Overwrite existing signed files"))
        self.output_overwrite_check.setObjectName("outputOverwriteCheck")
        self.output_overwrite_check.setAccessibleName(_("Overwrite existing signed files"))
        self.output_overwrite_check.setAccessibleDescription(
            _("Replace existing signed files instead of creating a unique copy")
        )
        self.output_overwrite_check.setChecked(bool(settings.output_overwrite))
        self._add_check(
            output_form,
            self.output_overwrite_check,
            _("Replace existing signed files instead of creating a unique copy"),
        )
        layout.addWidget(output_group)

        layout.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Security page
    # ------------------------------------------------------------------
    def _build_security_page(self) -> QWidget:
        page = QWidget()
        layout = self._page_layout(
            page,
            _("Security"),
            _("PIN cache, validation trust, long-term validation and audit"),
        )
        settings = self.settings

        pin_group, pin_form = self._form_group(_("PIN Cache"), "pinCacheGroup")
        self.pin_cache_check = QCheckBox(_("Enable PIN cache"))
        self.pin_cache_check.setObjectName("pinCacheCheck")
        self.pin_cache_check.setChecked(settings.pin_cache_enabled)
        self._add_check(pin_form, self.pin_cache_check)
        self.pin_cache_timeout_spin = self._make_spin(
            60,
            3600,
            settings.pin_cache_timeout_seconds,
            step=60,
            suffix=" s",
            object_name="pinCacheTimeoutSpin",
        )
        self._add_row(
            pin_form,
            _("Timeout (seconds)"),
            self.pin_cache_timeout_spin,
            _("Seconds before cached PIN expires (60-3600)"),
        )
        layout.addWidget(pin_group)

        p12_group, p12_form = self._form_group(_("PKCS#12 Credentials"), "pkcs12CredentialsGroup")
        self.remember_pkcs12_profiles_check = QCheckBox(_("Remember recent PKCS#12 profiles"))
        self.remember_pkcs12_profiles_check.setObjectName("rememberPkcs12ProfilesCheck")
        self.remember_pkcs12_profiles_check.setChecked(
            bool(getattr(settings, "remember_pkcs12_profiles", False))
        )
        self.remember_pkcs12_profiles_check.setAccessibleDescription(
            _(
                "Save recent PKCS#12 paths with label, fingerprint, serial and modification "
                "time in an owner-only file; passwords are never saved"
            )
        )
        self._add_check(
            p12_form,
            self.remember_pkcs12_profiles_check,
            _(
                "Save recent PKCS#12 paths with label, fingerprint, serial and modification "
                "time in an owner-only file; passwords are never saved"
            ),
        )
        self.p12_password_cache_check = QCheckBox(_("Cache PKCS#12 password in memory"))
        self.p12_password_cache_check.setObjectName("p12PasswordCacheCheck")
        self.p12_password_cache_check.setChecked(
            bool(getattr(settings, "p12_password_cache_enabled", False))
        )
        self.p12_password_cache_check.setAccessibleDescription(
            _(
                "Reuse the PKCS#12 password across signing batches until the timeout; "
                "kept in process memory only, never on disk or in the keyring"
            )
        )
        self._add_check(
            p12_form,
            self.p12_password_cache_check,
            _(
                "Reuse the PKCS#12 password across signing batches until the timeout; "
                "kept in process memory only, never on disk or in the keyring"
            ),
        )
        self.p12_password_cache_timeout_spin = self._make_spin(
            1,
            86400,
            int(getattr(settings, "p12_password_cache_timeout_seconds", 300)),
            step=30,
            suffix=" s",
            object_name="p12PasswordCacheTimeoutSpin",
        )
        self._add_row(
            p12_form,
            _("Password cache timeout (seconds)"),
            self.p12_password_cache_timeout_spin,
            _("Seconds before the in-memory PKCS#12 password expires (1-86400)"),
        )
        layout.addWidget(p12_group)

        trust_group, trust_form = self._form_group(_("Validation trust"), "validationTrustGroup")
        self.validation_use_system_trust_check = QCheckBox(_("Use system trust store"))
        self.validation_use_system_trust_check.setObjectName("validationUseSystemTrustCheck")
        self.validation_use_system_trust_check.setChecked(
            bool(getattr(settings, "validation_use_system_trust_store", True))
        )
        self._add_check(
            trust_form,
            self.validation_use_system_trust_check,
            _("Load trusted root CAs from the operating system trust store"),
        )
        self.validation_allow_network_check = QCheckBox(_("Allow network revocation checks"))
        self.validation_allow_network_check.setObjectName("validationAllowNetworkCheck")
        self.validation_allow_network_check.setChecked(
            bool(getattr(settings, "validation_allow_network", False))
        )
        self._add_check(
            trust_form,
            self.validation_allow_network_check,
            _("Fetch OCSP/CRL/AIA information over the network when not present in the PDF"),
        )
        self.validation_revocation_mode_combo = self._make_combo(
            revocation_mode_options(),
            getattr(settings, "validation_revocation_mode", "soft-fail"),
        )
        self.validation_revocation_mode_combo.setObjectName("validationRevocationModeCombo")
        self._add_row(
            trust_form,
            _("Revocation mode"),
            self.validation_revocation_mode_combo,
            _("How missing revocation information affects validation"),
        )
        self.validation_network_timeout_spin = self._make_spin(
            1,
            60,
            int(getattr(settings, "validation_network_timeout", 10)),
            suffix=" s",
            object_name="validationNetworkTimeoutSpin",
        )
        self._add_row(
            trust_form,
            _("Network timeout (seconds)"),
            self.validation_network_timeout_spin,
            _("Timeout for network revocation requests (1-60 seconds)"),
        )

        trust_list_container = QWidget(trust_group)
        trust_list_layout = QVBoxLayout(trust_list_container)
        trust_list_layout.setContentsMargins(0, 0, 0, 0)
        trust_list_layout.setSpacing(6)
        self.trust_roots_list = QListWidget(trust_list_container)
        self.trust_roots_list.setObjectName("trustRootsList")
        self.trust_roots_list.setAccessibleName(_("Trusted CAs and certificates"))
        self.trust_roots_list.setMinimumHeight(96)
        self.trust_roots_list.setToolTip(
            _("Custom root CAs and explicitly trusted self-signed certificates")
        )
        trust_list_layout.addWidget(self.trust_roots_list)

        trust_buttons = QHBoxLayout()
        trust_buttons.setContentsMargins(0, 0, 0, 0)
        trust_buttons.setSpacing(6)
        self.import_ca_button = QPushButton(_("Import CA…"), trust_list_container)
        self.import_ca_button.setObjectName("importCaButton")
        self.import_ca_button.setAutoDefault(False)
        self.import_ca_button.setAccessibleName(_("Import CA certificate"))
        icons.apply_icon(self.import_ca_button, "folder-open", tone="ink", size=16)
        self.import_ca_button.clicked.connect(self._on_import_ca)
        trust_buttons.addWidget(self.import_ca_button)
        self.trust_self_signed_button = QPushButton(_("Trust self-signed…"), trust_list_container)
        self.trust_self_signed_button.setObjectName("trustSelfSignedButton")
        self.trust_self_signed_button.setAutoDefault(False)
        self.trust_self_signed_button.setAccessibleName(_("Trust self-signed certificate"))
        icons.apply_icon(self.trust_self_signed_button, "shield", tone="ink", size=16)
        self.trust_self_signed_button.clicked.connect(self._on_trust_self_signed)
        trust_buttons.addWidget(self.trust_self_signed_button)
        self.remove_ca_button = QPushButton(_("Remove"), trust_list_container)
        self.remove_ca_button.setObjectName("removeCaButton")
        self.remove_ca_button.setAutoDefault(False)
        self.remove_ca_button.setAccessibleName(_("Remove trusted certificate"))
        icons.apply_icon(self.remove_ca_button, "trash", tone="ink", size=16)
        self.remove_ca_button.setEnabled(False)
        self.remove_ca_button.clicked.connect(self._on_remove_ca)
        trust_buttons.addWidget(self.remove_ca_button)
        trust_buttons.addStretch(1)
        trust_list_layout.addLayout(trust_buttons)

        self.trust_list_status_label = QLabel("", trust_list_container)
        self.trust_list_status_label.setObjectName("caption")
        self.trust_list_status_label.setWordWrap(True)
        self.trust_list_status_label.setAccessibleName(_("Trust store status"))
        self.trust_list_status_label.setTextInteractionFlags(
            Qt.TextInteractionFlag.TextSelectableByMouse
        )
        trust_list_layout.addWidget(self.trust_list_status_label)

        self._add_row(
            trust_form,
            _("Trusted CAs and certificates"),
            trust_list_container,
            _("Custom root CAs and explicitly trusted self-signed certificates"),
        )
        self._refresh_trust_roots()
        layout.addWidget(trust_group)

        # Compatibility aliases for descriptive widget names.
        self.validation_use_system_trust_store_check = self.validation_use_system_trust_check
        self.trust_store = self._trust_store
        self.trust_store_list = self.trust_roots_list
        self.validation_trust_list = self.trust_roots_list
        self.trusted_cas_list = self.trust_roots_list
        self.trust_store_status_label = self.trust_list_status_label

        ltv_group, ltv_form = self._form_group(_("Long Term Validation"), "ltvGroup")
        self.ltv_enabled_check = QCheckBox(_("Enable LTV (PAdES B-LT)"))
        self.ltv_enabled_check.setObjectName("ltvEnabledCheck")
        self.ltv_enabled_check.setChecked(settings.ltv_enabled)
        self._add_check(ltv_form, self.ltv_enabled_check)
        self.ltv_fail_open_check = QCheckBox(_("Continue on LTV failure"))
        self.ltv_fail_open_check.setObjectName("ltvFailOpenCheck")
        self.ltv_fail_open_check.setChecked(settings.ltv_fail_open)
        self._add_check(ltv_form, self.ltv_fail_open_check)
        self.ltv_ocsp_timeout_spin = self._make_spin(
            5, 60, settings.ltv_ocsp_timeout, suffix=" s", object_name="ltvOcspTimeoutSpin"
        )
        self._add_row(ltv_form, _("OCSP timeout (seconds)"), self.ltv_ocsp_timeout_spin)
        self.ltv_crl_timeout_spin = self._make_spin(
            10, 120, settings.ltv_crl_timeout, suffix=" s", object_name="ltvCrlTimeoutSpin"
        )
        self._add_row(ltv_form, _("CRL timeout (seconds)"), self.ltv_crl_timeout_spin)
        self.ltv_prefer_ocsp_check = QCheckBox(_("Prefer OCSP over CRL"))
        self.ltv_prefer_ocsp_check.setObjectName("ltvPreferOcspCheck")
        self.ltv_prefer_ocsp_check.setChecked(settings.ltv_prefer_ocsp)
        self._add_check(ltv_form, self.ltv_prefer_ocsp_check)
        layout.addWidget(ltv_group)

        archive_group, archive_form = self._form_group(
            _("Archive Timestamps (PAdES B-LTA)"), "archiveGroup"
        )
        self.archive_ts_enabled_check = QCheckBox(_("Enable archive timestamps"))
        self.archive_ts_enabled_check.setObjectName("archiveTsEnabledCheck")
        self.archive_ts_enabled_check.setChecked(settings.archive_ts_enabled)
        self._add_check(archive_form, self.archive_ts_enabled_check)
        self.archive_ts_auto_check = QCheckBox(_("Add archive timestamp automatically"))
        self.archive_ts_auto_check.setObjectName("archiveTsAutoCheck")
        self.archive_ts_auto_check.setChecked(settings.archive_ts_auto)
        self._add_check(archive_form, self.archive_ts_auto_check)
        self.archive_ts_tsa_urls_edit = QPlainTextEdit(self)
        self.archive_ts_tsa_urls_edit.setObjectName("archiveTsTsaUrlsEdit")
        self.archive_ts_tsa_urls_edit.setPlaceholderText(_("One URL per line"))
        self.archive_ts_tsa_urls_edit.setAccessibleName(_("Fallback archive TSA URLs"))
        self.archive_ts_tsa_urls_edit.setAccessibleDescription(
            _("Additional TSA URLs for archive timestamps, tried after the primary TSA")
        )
        configured_urls = getattr(settings, "archive_ts_tsa_urls", None) or []
        self.archive_ts_tsa_urls_edit.setPlainText(
            "\n".join(str(url) for url in configured_urls if str(url).strip())
        )
        self._add_row(
            archive_form,
            _("Fallback archive TSA URLs"),
            self.archive_ts_tsa_urls_edit,
            _(
                "Additional TSA URLs for archive timestamps, one per line; "
                "the primary TSA is tried first"
            ),
        )
        layout.addWidget(archive_group)

        audit_group, audit_form = self._form_group(_("Audit Trail"), "auditGroup")
        self.audit_enabled_check = QCheckBox(_("Enable audit logging"))
        self.audit_enabled_check.setObjectName("auditEnabledCheck")
        self.audit_enabled_check.setChecked(settings.audit_enabled)
        self._add_check(audit_form, self.audit_enabled_check)
        self.audit_retention_spin = self._make_spin(
            1,
            3650,
            settings.audit_retention_days,
            suffix=" " + _("days"),
            object_name="auditRetentionSpin",
        )
        self._add_row(audit_form, _("Retention (days)"), self.audit_retention_spin)
        layout.addWidget(audit_group)

        fips_group, fips_form = self._form_group(_("FIPS 140-2"), "fipsGroup")
        self.fips_mode_check = QCheckBox(_("Enable FIPS mode"))
        self.fips_mode_check.setObjectName("fipsModeCheck")
        self.fips_mode_check.setChecked(settings.fips_mode_enabled)
        self._add_check(fips_form, self.fips_mode_check)
        self.fips_strict_check = QCheckBox(_("Strict mode (reject non-FIPS algorithms)"))
        self.fips_strict_check.setObjectName("fipsStrictCheck")
        self.fips_strict_check.setChecked(settings.fips_strict_mode)
        self._add_check(fips_form, self.fips_strict_check)
        layout.addWidget(fips_group)

        layout.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Healthcare page
    # ------------------------------------------------------------------
    def _build_healthcare_page(self) -> QWidget:
        page = QWidget()
        layout = self._page_layout(
            page, _("Healthcare"), _("HIPAA session, emergency access and encryption")
        )
        settings = self.settings

        mode_group, mode_form = self._form_group(
            _("Healthcare Compliance Mode (HIPAA)"), "healthcareModeGroup"
        )
        self.healthcare_mode_check = QCheckBox(_("Enable Healthcare Mode"))
        self.healthcare_mode_check.setObjectName("healthcareModeCheck")
        self.healthcare_mode_check.setChecked(settings.healthcare_mode)
        self._add_check(mode_form, self.healthcare_mode_check)
        layout.addWidget(mode_group)

        session_group, session_form = self._form_group(
            _("Session Management"), "healthcareSessionGroup"
        )
        self.healthcare_session_timeout_spin = self._make_spin(
            5,
            60,
            settings.healthcare_session_timeout_minutes,
            suffix=" " + _("min"),
            object_name="healthcareSessionTimeoutSpin",
        )
        self._add_row(
            session_form,
            _("Auto-logoff timeout (minutes)"),
            self.healthcare_session_timeout_spin,
        )
        self.healthcare_max_sessions_spin = self._make_spin(
            1,
            10,
            settings.healthcare_max_sessions,
            object_name="healthcareMaxSessionsSpin",
        )
        self._add_row(
            session_form, _("Maximum concurrent sessions"), self.healthcare_max_sessions_spin
        )
        layout.addWidget(session_group)

        emergency_group, emergency_form = self._form_group(
            _("Emergency Access"), "healthcareEmergencyGroup"
        )
        self.healthcare_emergency_duration_spin = self._make_spin(
            1,
            24,
            settings.healthcare_emergency_duration_hours,
            suffix=" " + _("h"),
            object_name="healthcareEmergencyDurationSpin",
        )
        self._add_row(
            emergency_form,
            _("Emergency access duration (hours)"),
            self.healthcare_emergency_duration_spin,
        )
        self.healthcare_emergency_approval_check = QCheckBox(_("Require admin approval"))
        self.healthcare_emergency_approval_check.setObjectName("healthcareEmergencyApprovalCheck")
        self.healthcare_emergency_approval_check.setChecked(
            settings.healthcare_emergency_require_approval
        )
        self._add_check(emergency_form, self.healthcare_emergency_approval_check)
        layout.addWidget(emergency_group)

        encryption_group, encryption_form = self._form_group(_("Encryption"), "encryptionGroup")
        self.encryption_hipaa_check = QCheckBox(_("Enforce HIPAA encryption"))
        self.encryption_hipaa_check.setObjectName("encryptionHipaaCheck")
        self.encryption_hipaa_check.setChecked(settings.encryption_hipaa_mode)
        self._add_check(encryption_form, self.encryption_hipaa_check)
        self.encryption_strength_combo = self._make_combo(
            encryption_options(), settings.encryption_default_strength
        )
        self.encryption_strength_combo.setObjectName("encryptionStrengthCombo")
        self._add_row(encryption_form, _("Encryption strength"), self.encryption_strength_combo)
        self.encryption_keyring_check = QCheckBox(_("Store passwords in keyring"))
        self.encryption_keyring_check.setObjectName("encryptionKeyringCheck")
        self.encryption_keyring_check.setChecked(settings.encryption_store_in_keyring)
        self._add_check(encryption_form, self.encryption_keyring_check)
        self.encryption_allow_print_check = QCheckBox(_("Allow printing"))
        self.encryption_allow_print_check.setObjectName("encryptionAllowPrintCheck")
        self.encryption_allow_print_check.setChecked(settings.encryption_default_allow_print)
        self._add_check(encryption_form, self.encryption_allow_print_check)
        self.encryption_allow_copy_check = QCheckBox(_("Allow content copying"))
        self.encryption_allow_copy_check.setObjectName("encryptionAllowCopyCheck")
        self.encryption_allow_copy_check.setChecked(settings.encryption_default_allow_copy)
        self._add_check(encryption_form, self.encryption_allow_copy_check)
        self.encryption_output_suffix_edit = QLineEdit(settings.encryption_output_suffix)
        self.encryption_output_suffix_edit.setObjectName("encryptionOutputSuffixEdit")
        self._add_row(
            encryption_form,
            _("Encryption output suffix"),
            self.encryption_output_suffix_edit,
        )
        layout.addWidget(encryption_group)

        layout.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Compliance page
    # ------------------------------------------------------------------
    def _build_compliance_page(self) -> QWidget:
        page = QWidget()
        layout = self._page_layout(
            page, _("Compliance"), _("Argentina, eIDAS, remote signing and electronic seals")
        )
        settings = self.settings

        argentina_group, argentina_form = self._form_group(
            _("Argentina Compliance (Ley 25.506)"), "argentinaGroup"
        )
        self.argentine_enabled_check = QCheckBox(_("Enable Argentine compliance"))
        self.argentine_enabled_check.setObjectName("argentineEnabledCheck")
        self.argentine_enabled_check.setChecked(settings.argentine_compliance_enabled)
        self._add_check(argentina_form, self.argentine_enabled_check)
        self.argentine_strict_check = QCheckBox(
            _("Strict mode (licensed Argentine certifiers only)")
        )
        self.argentine_strict_check.setObjectName("argentineStrictCheck")
        self.argentine_strict_check.setChecked(settings.argentine_strict_mode)
        self._add_check(argentina_form, self.argentine_strict_check)

        preset_card = QFrame(argentina_group)
        preset_card.setObjectName("insetCard")
        preset_card_layout = QVBoxLayout(preset_card)
        preset_card_layout.setContentsMargins(12, 10, 12, 10)
        preset_card_layout.setSpacing(8)
        preset_row = QWidget(preset_card)
        preset_layout = QHBoxLayout(preset_row)
        preset_layout.setContentsMargins(0, 0, 0, 0)
        preset_layout.setSpacing(10)
        preset_hint = QLabel(
            _("LTV + Archive TS + FIPS mode + Audit trail (recommended for Ley 25.506)")
        )
        preset_hint.setObjectName("caption")
        preset_hint.setWordWrap(True)
        self.argentina_preset_button = QPushButton(_("Apply Argentina preset"))
        self.argentina_preset_button.setObjectName("argentinaPresetButton")
        self.argentina_preset_button.setAutoDefault(False)
        self.argentina_preset_button.setToolTip(
            _("Enable LTV, archive timestamps, FIPS and audit defaults")
        )
        self.argentina_preset_button.setAccessibleDescription(
            _("Enable LTV, archive timestamps, FIPS and audit defaults")
        )
        preset_layout.addWidget(preset_hint, 1)
        preset_layout.addWidget(self.argentina_preset_button)
        preset_card_layout.addWidget(preset_row)
        self.argentina_preset_status_label = QLabel("")
        self.argentina_preset_status_label.setObjectName("caption")
        self.argentina_preset_status_label.setWordWrap(True)
        self.argentina_preset_status_label.setVisible(False)
        preset_card_layout.addWidget(self.argentina_preset_status_label)
        argentina_form.addRow(preset_card)
        self._register_search_entry(preset_card, argentina_group)
        layout.addWidget(argentina_group)

        eidas_group, eidas_form = self._form_group(
            _("eIDAS Compliance (EU 2024/1183)"), "eidasGroup"
        )
        self.eidas_enabled_check = QCheckBox(_("Enable eIDAS validation"))
        self.eidas_enabled_check.setObjectName("eidasEnabledCheck")
        self.eidas_enabled_check.setChecked(settings.eidas_enabled)
        self._add_check(eidas_form, self.eidas_enabled_check)
        self.eidas_enforce_qualified_check = QCheckBox(_("Enforce qualified signatures"))
        self.eidas_enforce_qualified_check.setObjectName("eidasEnforceQualifiedCheck")
        self.eidas_enforce_qualified_check.setChecked(settings.eidas_enforce_qualified)
        self._add_check(eidas_form, self.eidas_enforce_qualified_check)
        self.eidas_validation_mode_combo = self._make_combo(
            eidas_validation_modes(), settings.eidas_validation_mode
        )
        self.eidas_validation_mode_combo.setObjectName("eidasValidationModeCombo")
        self._add_row(eidas_form, _("Validation mode"), self.eidas_validation_mode_combo)
        self.eidas_cache_days_spin = self._make_spin(
            1,
            30,
            settings.eidas_cache_days,
            suffix=" " + _("days"),
            object_name="eidasCacheDaysSpin",
        )
        self._add_row(eidas_form, _("Cache duration"), self.eidas_cache_days_spin)
        self.eidas_auto_update_check = QCheckBox(_("Auto-update trusted lists"))
        self.eidas_auto_update_check.setObjectName("eidasAutoUpdateCheck")
        self.eidas_auto_update_check.setChecked(settings.eidas_auto_update)
        self._add_check(eidas_form, self.eidas_auto_update_check)
        layout.addWidget(eidas_group)

        territories_group, territories_layout = self._box_group(
            _("EU/EEA Territories"), "eidasTerritoriesGroup"
        )
        territories_card = QFrame(territories_group)
        territories_card.setObjectName("insetCard")
        territories_card_layout = QVBoxLayout(territories_card)
        territories_card_layout.setContentsMargins(10, 10, 10, 10)
        territories_card_layout.setSpacing(8)
        self.eidas_territories_label = QLabel("", territories_card)
        self.eidas_territories_label.setObjectName("caption")
        self.eidas_territories_label.setAccessibleName(_("Territory selection summary"))
        territories_card_layout.addWidget(self.eidas_territories_label)

        grid_widget = QWidget(territories_card)
        grid_widget.setAccessibleName(_("EU and EEA territories"))
        grid = QGridLayout(grid_widget)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setHorizontalSpacing(14)
        grid.setVerticalSpacing(4)
        grid.setColumnStretch(0, 1)
        grid.setColumnStretch(1, 1)

        selected_territories = set(settings.eidas_eutl_territories or [])
        for index, (code, name) in enumerate(EU_EEA_TERRITORIES.items()):
            check = QCheckBox(f"{name} ({code})", grid_widget)
            check.setObjectName(f"territory_{code}")
            check.setChecked(code in selected_territories if selected_territories else True)
            check.toggled.connect(self._on_territories_toggled)
            self.eidas_territory_checks[code] = check
            grid.addWidget(check, index // 2, index % 2)
        territories_card_layout.addWidget(grid_widget)
        territories_layout.addWidget(territories_card)
        layout.addWidget(territories_group)
        self._register_group_entry(territories_group)

        remote_group, remote_form = self._form_group(
            _("Remote Signing (CSC API v2)"), "remoteSigningGroup"
        )
        self.remote_signing_enabled_check = QCheckBox(_("Enable remote signing"))
        self.remote_signing_enabled_check.setObjectName("remoteSigningEnabledCheck")
        self.remote_signing_enabled_check.setChecked(settings.remote_signing_enabled)
        self._add_check(remote_form, self.remote_signing_enabled_check)
        remote_hint = QLabel(
            _("Presets fill the endpoints below; adjust them only for a custom QTSP."),
            remote_group,
        )
        remote_hint.setObjectName("caption")
        remote_hint.setWordWrap(True)
        remote_form.addRow(remote_hint)
        self._register_search_entry(remote_hint, remote_group)

        preset_options = [(QTSP_PRESETS[key].name, key) for key in self._qtsp_preset_keys]
        initial_preset = (
            settings.remote_signing_qtsp_preset
            if settings.remote_signing_qtsp_preset in QTSP_PRESETS
            else "custom"
        )
        self.remote_signing_preset_combo = self._make_combo(preset_options, initial_preset)
        self.remote_signing_preset_combo.setObjectName("remoteSigningPresetCombo")
        self._add_row(remote_form, _("QTSP provider"), self.remote_signing_preset_combo)
        self.remote_signing_service_edit = QLineEdit(settings.remote_signing_service_url or "")
        self.remote_signing_service_edit.setObjectName("remoteSigningServiceEdit")
        self._add_row(remote_form, _("Service URL"), self.remote_signing_service_edit)
        self.remote_signing_authorize_edit = QLineEdit(settings.remote_signing_authorize_url or "")
        self.remote_signing_authorize_edit.setObjectName("remoteSigningAuthorizeEdit")
        self._add_row(remote_form, _("Authorize URL"), self.remote_signing_authorize_edit)
        self.remote_signing_token_edit = QLineEdit(settings.remote_signing_token_url or "")
        self.remote_signing_token_edit.setObjectName("remoteSigningTokenEdit")
        self._add_row(remote_form, _("Token URL"), self.remote_signing_token_edit)
        self.remote_signing_client_id_edit = QLineEdit(settings.remote_signing_client_id or "")
        self.remote_signing_client_id_edit.setObjectName("remoteSigningClientIdEdit")
        self._add_row(remote_form, _("Client ID"), self.remote_signing_client_id_edit)
        self.remote_signing_timeout_spin = self._make_spin(
            5,
            120,
            settings.remote_signing_timeout,
            step=5,
            suffix=" s",
            object_name="remoteSigningTimeoutSpin",
        )
        self._add_row(remote_form, _("Timeout (seconds)"), self.remote_signing_timeout_spin)
        self.remote_signing_verify_ssl_check = QCheckBox(_("Verify SSL certificates"))
        self.remote_signing_verify_ssl_check.setObjectName("remoteSigningVerifySslCheck")
        self.remote_signing_verify_ssl_check.setChecked(settings.remote_signing_verify_ssl)
        self._add_check(remote_form, self.remote_signing_verify_ssl_check)
        layout.addWidget(remote_group)

        seals_group, seals_form = self._form_group(
            _("Electronic Seals (eIDAS Art. 35-40)"), "sealsGroup"
        )
        self.seal_enabled_check = QCheckBox(_("Enable electronic seals"))
        self.seal_enabled_check.setObjectName("sealEnabledCheck")
        self.seal_enabled_check.setChecked(settings.seal_enabled)
        self._add_check(seals_form, self.seal_enabled_check)
        self.seal_type_combo = self._make_combo(seal_types(), settings.seal_default_type)
        self.seal_type_combo.setObjectName("sealTypeCombo")
        self._add_row(seals_form, _("Seal type"), self.seal_type_combo)
        self.seal_appearance_combo = self._make_combo(seal_appearances(), settings.seal_appearance)
        self.seal_appearance_combo.setObjectName("sealAppearanceCombo")
        self._add_row(seals_form, _("Seal appearance"), self.seal_appearance_combo)
        self.seal_include_timestamp_check = QCheckBox(_("Include timestamp"))
        self.seal_include_timestamp_check.setObjectName("sealIncludeTimestampCheck")
        self.seal_include_timestamp_check.setChecked(settings.seal_include_timestamp)
        self._add_check(seals_form, self.seal_include_timestamp_check)
        layout.addWidget(seals_group)

        layout.addStretch(1)
        return page

    # ------------------------------------------------------------------
    # Signal wiring
    # ------------------------------------------------------------------
    def _connect_signals(self) -> None:
        self.tsa_preset_combo.currentIndexChanged.connect(self._on_tsa_preset_changed)
        self.tsa_preset_combo.currentIndexChanged.connect(self._update_dependencies)
        self.tsa_password_toggle.toggled.connect(self._on_password_toggle_changed)
        self.nss_browse_button.clicked.connect(self._on_browse_nss)
        self.signature_image_browse_button.clicked.connect(self._on_browse_signature_image)

        self.template_combo.currentIndexChanged.connect(self._on_template_selection_changed)
        self.default_visible_check.toggled.connect(self._on_default_visible_toggled)
        self.import_template_button.clicked.connect(self._on_import_template)
        self.create_template_button.clicked.connect(self._on_create_template)
        self.edit_template_button.clicked.connect(self._on_edit_template)
        self.delete_template_button.clicked.connect(self._on_delete_template)

        self.remote_signing_preset_combo.currentIndexChanged.connect(self._on_qtsp_preset_changed)
        self.argentina_preset_button.clicked.connect(self._apply_argentina_preset)
        self.theme_combo.currentIndexChanged.connect(self._on_theme_changed)
        self.search_edit.textChanged.connect(self._apply_search)
        self.reset_button.clicked.connect(self._reset_current_page)
        self.trust_roots_list.itemSelectionChanged.connect(self._update_trust_actions)

        for master in (
            self.recent_files_check,
            self.pin_cache_check,
            self.p12_password_cache_check,
            self.validation_allow_network_check,
            self.ltv_enabled_check,
            self.archive_ts_enabled_check,
            self.audit_enabled_check,
            self.fips_mode_check,
            self.qr_enabled_check,
            self.healthcare_mode_check,
            self.encryption_hipaa_check,
            self.eidas_enabled_check,
            self.remote_signing_enabled_check,
            self.seal_enabled_check,
            self.argentine_enabled_check,
        ):
            master.toggled.connect(self._update_dependencies)

    def _connect_dirty_tracking(self) -> None:
        for widget in self._editable_widgets():
            if isinstance(widget, QCheckBox):
                widget.toggled.connect(self._on_widget_changed)
            elif isinstance(widget, QComboBox):
                widget.currentIndexChanged.connect(self._on_widget_changed)
            elif isinstance(widget, QSpinBox):
                widget.valueChanged.connect(self._on_widget_changed)
            elif isinstance(widget, (QLineEdit, QPlainTextEdit)):
                widget.textChanged.connect(self._on_widget_changed)
        for check in self.eidas_territory_checks.values():
            check.toggled.connect(self._on_widget_changed)

    def _editable_widgets(self) -> list[QWidget]:
        widgets: list[QWidget] = []
        seen: set[int] = set()
        for widget in (*self._setting_widgets.values(), self.tsa_preset_combo):
            if id(widget) not in seen:
                seen.add(id(widget))
                widgets.append(widget)
        return widgets

    def _on_widget_changed(self, *_args: object) -> None:
        self._update_dirty_state()

    # ------------------------------------------------------------------
    # General page handlers
    # ------------------------------------------------------------------
    def _on_browse_nss(self) -> None:
        current = self.nss_path_edit.text().strip()
        start = current if current and Path(current).exists() else str(Path.home())
        folder = QFileDialog.getExistingDirectory(self, _("Select NSS Database Folder"), start)
        if folder:
            self.nss_path_edit.setText(folder)

    def _on_password_toggle_changed(self, checked: bool) -> None:
        self.tsa_password_edit.setEchoMode(
            QLineEdit.EchoMode.Normal if checked else QLineEdit.EchoMode.Password
        )
        icons.apply_icon(
            self.tsa_password_toggle,
            "eye-off" if checked else "eye",
            tone="muted",
            size=18,
        )

    def _on_tsa_preset_changed(self, index: int) -> None:
        if index < 0:
            return
        url = self.tsa_preset_combo.itemData(index)
        if url is None:
            # Custom URL: keep whatever the user has typed.
            return
        self.tsa_url_edit.setText(str(url))

    # ------------------------------------------------------------------
    # Signature page handlers
    # ------------------------------------------------------------------
    def _build_template_choices(self) -> tuple[list[tuple[str, str]], dict[str, str]]:
        choices: list[tuple[str, str]] = [("", _("Text stamp (no template)"))]
        sources: dict[str, str] = {}
        try:
            templates = list_all_templates()
        except Exception as exc:
            logger.debug(f"Could not list templates: {exc}")
            templates = []
        labels = {
            "default": _("Default (simple text)"),
            "corporate": _("Corporate"),
            "minimal": _("Minimal"),
            "with_qr": _("With QR Code"),
        }
        for name, source in templates:
            sources[str(name)] = str(source)
            label = labels.get(str(name), str(name).replace("_", " ").title())
            if source == "user":
                label = f"{label} ({_('custom')})"
            choices.append((str(name), label))
        return choices, sources

    def _refresh_templates(self, select_name: str | None = None) -> None:
        if select_name is None:
            current = self.template_combo.currentData()
            current_name = "" if current is None else str(current)
        else:
            current_name = select_name

        choices, sources = self._build_template_choices()
        self.template_combo.blockSignals(True)
        self.template_combo.clear()
        for value, label in choices:
            self.template_combo.addItem(label, value)
        index = self.template_combo.findData(current_name)
        if index < 0:
            index = 0
        self.template_combo.setCurrentIndex(index)
        self.template_combo.blockSignals(False)
        self._template_choices = [value for value, _label in choices]
        self._template_sources = sources
        self._on_template_selection_changed()
        self._update_signature_helper()

    def _current_template_name(self) -> str:
        value = self.template_combo.currentData()
        if value is None:
            return ""
        text = str(value)
        return "" if text == TEXT_STAMP_VALUE else text

    def _current_template_has_qr(self) -> bool:
        name = self._current_template_name()
        if not name:
            return False
        try:
            template = load_template(name)
        except Exception as exc:
            logger.debug(f"Could not inspect template '{name}' for QR layer: {exc}")
            return False
        if template is None:
            return False
        layers = getattr(template, "layers", None) or []
        return any(getattr(layer, "type", None) == "qr" for layer in layers)

    def _update_signature_dependencies(self) -> None:
        if not hasattr(self, "signature_width_spin"):
            return
        template_selected = bool(self._current_template_name())
        template_has_qr = template_selected and self._current_template_has_qr()

        # Template layout/size/image come from the template definition.
        for control in (
            self.signature_width_spin,
            self.signature_height_spin,
            self.signature_image_edit,
            self.signature_image_browse_button,
        ):
            self._set_control_enabled(control, not template_selected)

        # qr_enabled can overlay a template that lacks its own QR layer.
        self._set_control_enabled(self.qr_enabled_check, not template_has_qr)
        self._set_control_enabled(
            self.qr_position_combo,
            not template_has_qr and self.qr_enabled_check.isChecked(),
        )

    def _on_template_selection_changed(self, *_args: object) -> None:
        self._update_template_preview()
        self._update_template_actions()
        if not self._syncing_signature_controls and not self.default_visible_check.isChecked():
            self.default_visible_check.setChecked(True)
        self._update_signature_dependencies()
        self._update_signature_helper()
        self._update_dirty_state()

    def _on_default_visible_toggled(self, _checked: bool = False) -> None:
        if self._syncing_signature_controls:
            return
        self._update_signature_helper()
        self._update_dirty_state()

    def _update_signature_helper(self) -> None:
        if not hasattr(self, "template_hint") or not hasattr(self, "default_visible_check"):
            return
        if not self.default_visible_check.isChecked():
            text = _(
                'Signatures are invisible by default. Enable "Visible signature by '
                'default" to use this stamp.'
            )
        elif self._current_template_name():
            if self._current_template_has_qr():
                text = _(
                    "The selected template controls the stamp layout, size, image and QR code."
                )
            else:
                text = _(
                    "The selected template controls the stamp layout, size and image. "
                    "Enable the QR code option to overlay a QR code."
                )
        else:
            text = _(
                "No template selected: a visible text stamp uses the width, height, "
                "image and QR settings below."
            )
        self.template_hint.setText(text)

    def _update_template_actions(self) -> None:
        name = self.template_combo.currentData()
        is_user = bool(name) and self._template_sources.get(str(name)) == "user"
        self.edit_template_button.setEnabled(is_user)
        self.delete_template_button.setEnabled(is_user)

    def _update_template_preview(self) -> None:
        name = self.template_combo.currentData()
        if not name:
            self.template_preview_label.clear()
            self.template_preview_label.setText(_("Text-only signature stamp"))
            return
        try:
            template = load_template(str(name))
            if template is None:
                raise ValueError(f"Template not found: {name}")
            image = render_preview(
                template,
                width_px=280,
                templates_dir=get_builtin_templates_dir(),
            )
            pixmap = _pil_to_pixmap(image).scaled(
                280,
                112,
                Qt.AspectRatioMode.KeepAspectRatio,
                Qt.TransformationMode.SmoothTransformation,
            )
            if pixmap.isNull():
                raise ValueError("Empty preview")
            self.template_preview_label.setPixmap(pixmap)
            self.template_preview_label.setText("")
        except Exception as exc:
            logger.debug(f"Could not render template preview for '{name}': {exc}")
            self.template_preview_label.clear()
            self.template_preview_label.setText(_("Text-only signature stamp"))

    def _set_template_status(self, message: str, *, error: bool = False) -> None:
        self.template_status_label.setText(message)
        self.template_status_label.setObjectName("errorText" if error else "caption")
        repolish(self.template_status_label)

    # ------------------------------------------------------------------
    # Validation trust store handlers
    # ------------------------------------------------------------------
    def _set_trust_status(self, message: str, *, error: bool = False) -> None:
        self.trust_list_status_label.setText(message)
        self.trust_list_status_label.setObjectName("errorText" if error else "caption")
        repolish(self.trust_list_status_label)

    def _refresh_trust_roots(self) -> None:
        self.trust_roots_list.clear()
        try:
            certs = self._trust_store.list_custom_cas()
        except Exception as exc:
            logger.error(f"Failed to list custom trust roots: {exc}")
            self._set_trust_status(
                _("Failed to list trusted certificates: {}").format(exc), error=True
            )
            self._update_trust_actions()
            return
        for cert in certs:
            subject = cert.subject.rfc4514_string()
            item = QListWidgetItem(subject)
            fingerprint = cert.fingerprint(hashes.SHA256()).hex()
            item.setData(Qt.ItemDataRole.UserRole, fingerprint)
            item.setToolTip(fingerprint)
            self.trust_roots_list.addItem(item)
        self._update_trust_actions()

    def _update_trust_actions(self) -> None:
        self.remove_ca_button.setEnabled(bool(self.trust_roots_list.selectedItems()))

    def _selected_trust_fingerprint(self) -> str | None:
        items = self.trust_roots_list.selectedItems()
        if not items:
            return None
        value = items[0].data(Qt.ItemDataRole.UserRole)
        return str(value) if value else None

    def _on_import_ca(self) -> None:
        file_path, _selected_filter = QFileDialog.getOpenFileName(
            self,
            _("Import CA Certificate"),
            "",
            _("Certificates (*.pem *.crt *.cer *.der);;All files (*)"),
        )
        if not file_path:
            return
        try:
            cert = self._trust_store.add_custom_ca(file_path)
        except Exception as exc:
            logger.error(f"Failed to import CA certificate: {exc}")
            self._set_trust_status(_("Failed to import CA: {}").format(exc), error=True)
            return
        self._refresh_trust_roots()
        self._set_trust_status(_("CA imported: {}").format(cert.subject.rfc4514_string()))

    def _on_trust_self_signed(self) -> None:
        file_path, _selected_filter = QFileDialog.getOpenFileName(
            self,
            _("Trust Self-Signed Certificate"),
            "",
            _("Certificates (*.pem *.crt *.cer *.der);;All files (*)"),
        )
        if not file_path:
            return
        try:
            cert = self._trust_store.add_trusted_certificate(file_path)
        except Exception as exc:
            logger.error(f"Failed to trust self-signed certificate: {exc}")
            self._set_trust_status(_("Failed to trust certificate: {}").format(exc), error=True)
            return
        self._refresh_trust_roots()
        self._set_trust_status(
            _("Self-signed certificate trusted: {}").format(cert.subject.rfc4514_string())
        )

    def _on_remove_ca(self) -> None:
        fingerprint = self._selected_trust_fingerprint()
        if not fingerprint:
            self._set_trust_status(_("Select a certificate to remove"), error=True)
            return
        try:
            removed = self._trust_store.remove_custom_ca(fingerprint)
        except Exception as exc:
            logger.error(f"Failed to remove trusted certificate: {exc}")
            self._set_trust_status(_("Failed to remove certificate: {}").format(exc), error=True)
            return
        self._refresh_trust_roots()
        if removed:
            self._set_trust_status(_("Trusted certificate removed"))
        else:
            self._set_trust_status(_("Trusted certificate not found"), error=True)

    def _on_template_saved(self, name: str) -> None:
        self._refresh_templates(select_name=name)
        self._set_template_status(_("Template '{}' saved").format(name))

    def _on_create_template(self) -> None:
        editor = TemplateEditorDialog(
            self,
            on_template_saved=self._on_template_saved,
        )
        self._template_editor = editor
        editor.open()

    def _on_edit_template(self) -> None:
        name = self.template_combo.currentData()
        if not name or self._template_sources.get(str(name)) != "user":
            return
        template = load_template(str(name))
        if template is None:
            self._set_template_status(_("Failed to load template '{}'").format(name), error=True)
            return
        editor = TemplateEditorDialog(
            self,
            edit_template=template,
            on_template_saved=self._on_template_saved,
        )
        self._template_editor = editor
        editor.open()

    def _on_delete_template(self) -> None:
        name = self.template_combo.currentData()
        if not name or self._template_sources.get(str(name)) != "user":
            return
        answer = QMessageBox.question(
            self,
            _("Delete Template?"),
            _("Are you sure you want to delete the template '{}'?").format(name),
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            QMessageBox.StandardButton.No,
        )
        if answer != QMessageBox.StandardButton.Yes:
            return
        try:
            deleted = delete_user_template(str(name))
        except Exception as exc:
            logger.error(f"Failed to delete template: {exc}")
            self._set_template_status(_("Delete failed: {}").format(exc), error=True)
            return
        if not deleted:
            self._set_template_status(
                _("Template '{}' could not be deleted").format(name), error=True
            )
            return
        self._refresh_templates(select_name="")
        self._set_template_status(_("Template '{}' deleted").format(name))

    def _on_import_template(self) -> None:
        file_path, _selected_filter = QFileDialog.getOpenFileName(
            self,
            _("Import Template"),
            "",
            _("JSON files (*.json);;All files (*)"),
        )
        if not file_path:
            return
        path = Path(file_path)
        errors = validate_template_file(path)
        if errors:
            self._set_template_status(
                _("Invalid template: {}").format(", ".join(errors)), error=True
            )
            return
        template = load_template_from_path(path)
        if template is None:
            self._set_template_status(_("Failed to load template"), error=True)
            return
        try:
            save_user_template(template)
        except Exception as exc:
            logger.error(f"Failed to import template: {exc}")
            self._set_template_status(_("Import failed: {}").format(exc), error=True)
            return
        self._refresh_templates(select_name=template.name)
        self._set_template_status(_("Template '{}' imported successfully").format(template.name))

    def _on_browse_signature_image(self) -> None:
        current = self.signature_image_edit.text().strip()
        start = str(Path(current).parent) if current else ""
        file_path, _selected_filter = QFileDialog.getOpenFileName(
            self,
            _("Select Signature Image"),
            start,
            _("Images (*.png *.jpg *.jpeg);;All files (*)"),
        )
        if file_path:
            self.signature_image_edit.setText(file_path)

    # ------------------------------------------------------------------
    # Compliance handlers
    # ------------------------------------------------------------------
    def _on_territories_toggled(self, _checked: bool = False) -> None:
        self._update_territories_label()

    def _update_territories_label(self) -> None:
        total = len(self.eidas_territory_checks)
        selected = sum(1 for check in self.eidas_territory_checks.values() if check.isChecked())
        if total == 0 or selected == 0 or selected == total:
            self.eidas_territories_label.setText(_("All territories selected"))
        else:
            self.eidas_territories_label.setText(
                _("{count} of {total} selected").format(count=selected, total=total)
            )

    def _apply_argentina_preset(self) -> None:
        self.argentine_enabled_check.setChecked(True)
        self.argentine_strict_check.setChecked(False)
        self.ltv_enabled_check.setChecked(True)
        self.ltv_fail_open_check.setChecked(True)
        self.ltv_prefer_ocsp_check.setChecked(True)
        self.archive_ts_enabled_check.setChecked(True)
        self.archive_ts_auto_check.setChecked(False)
        self.fips_mode_check.setChecked(True)
        self.fips_strict_check.setChecked(False)
        self.audit_enabled_check.setChecked(True)
        self.audit_retention_spin.setValue(365)
        self.argentina_preset_status_label.setText(_("Preset applied — click Save to persist"))
        self.argentina_preset_status_label.setVisible(True)

    def _on_qtsp_preset_changed(self, index: int) -> None:
        if index < 0:
            return
        key = self._qtsp_preset_keys[index] if index < len(self._qtsp_preset_keys) else ""
        if key == "custom":
            return
        preset = QTSP_PRESETS.get(key)
        if preset is None:
            return
        self.remote_signing_service_edit.setText(preset.service_url)
        self.remote_signing_authorize_edit.setText(preset.authorize_url)
        self.remote_signing_token_edit.setText(preset.token_url)
        self.remote_signing_client_id_edit.setText(preset.client_id)

    # ------------------------------------------------------------------
    # Search, dependencies, dirty state, reset and live theme
    # ------------------------------------------------------------------
    def eventFilter(self, watched: QObject, event: QEvent) -> bool:  # noqa: N802 - Qt override
        if watched is self.stack and event.type() in (
            QEvent.Type.Resize,
            QEvent.Type.Show,
        ):
            self.no_results_container.setGeometry(self.stack.rect())
        return super().eventFilter(watched, event)

    def _entry_search_text(self, entry: _SearchEntry) -> str:
        parts = [entry.label_text, entry.tooltip]
        if entry.group is not None:
            parts.append(entry.group.title())
        target = entry.control if entry.control is not None else entry.widget
        parts.append(_collect_widget_text(target))
        return _normalize_search_text("\n".join(parts))

    def _apply_search(self, query: str) -> None:
        normalized = _normalize_search_text(query or "").strip()
        if not normalized:
            for entry in self._search_entries:
                entry.widget.setVisible(True)
            for group in self._search_groups:
                group.setVisible(True)
            for index in range(self.nav_list.count()):
                self.nav_list.item(index).setHidden(False)
            self.no_results_container.setVisible(False)
            return

        matched: set[int] = set()
        page_matches = [False] * self.nav_list.count()
        for index, entry in enumerate(self._search_entries):
            if normalized in self._entry_search_text(entry):
                matched.add(index)
                page_matches[entry.page_index] = True
        for index, entry in enumerate(self._search_entries):
            entry.widget.setVisible(index in matched)
        for group in self._search_groups:
            group.setVisible(
                any(
                    index in matched and entry.group is group
                    for index, entry in enumerate(self._search_entries)
                )
            )
        for page_index in range(self.nav_list.count()):
            self.nav_list.item(page_index).setHidden(not page_matches[page_index])

        if any(page_matches):
            self._show_no_results(False)
            first = page_matches.index(True)
            if self.nav_list.currentRow() != first:
                self.nav_list.setCurrentRow(first)
            else:
                self.stack.setCurrentIndex(first)
        else:
            self._show_no_results(True)

    def _show_no_results(self, visible: bool) -> None:
        if visible:
            self.no_results_container.setGeometry(self.stack.rect())
            self.no_results_container.setVisible(True)
            self.no_results_container.raise_()
        else:
            self.no_results_container.setVisible(False)

    def _build_setting_index(self) -> None:
        self._setting_widgets = {
            "nss_db_path": self.nss_path_edit,
            "tsa_url": self.tsa_url_edit,
            "tsa_username": self.tsa_username_edit,
            "tsa_password": self.tsa_password_edit,
            "theme": self.theme_combo,
            "language": self.language_combo,
            "log_level": self.log_level_combo,
            "recent_files_enabled": self.recent_files_check,
            "recent_files_limit": self.recent_files_limit_spin,
            "system_notifications_enabled": self.notifications_check,
            "default_visible": self.default_visible_check,
            "default_page": self.page_combo,
            "signature_width_mm": self.signature_width_spin,
            "signature_height_mm": self.signature_height_spin,
            "signature_image_path": self.signature_image_edit,
            "qr_enabled": self.qr_enabled_check,
            "qr_position": self.qr_position_combo,
            "signature_template": self.template_combo,
            "output_suffix": self.output_suffix_edit,
            "output_overwrite": self.output_overwrite_check,
            "default_signature_reason": self.signature_reason_edit,
            "default_signature_location": self.signature_location_edit,
            "default_signature_contact": self.signature_contact_edit,
            "pin_cache_enabled": self.pin_cache_check,
            "pin_cache_timeout_seconds": self.pin_cache_timeout_spin,
            "remember_pkcs12_profiles": self.remember_pkcs12_profiles_check,
            "p12_password_cache_enabled": self.p12_password_cache_check,
            "p12_password_cache_timeout_seconds": self.p12_password_cache_timeout_spin,
            "validation_use_system_trust_store": self.validation_use_system_trust_check,
            "validation_allow_network": self.validation_allow_network_check,
            "validation_revocation_mode": self.validation_revocation_mode_combo,
            "validation_network_timeout": self.validation_network_timeout_spin,
            "ltv_enabled": self.ltv_enabled_check,
            "ltv_fail_open": self.ltv_fail_open_check,
            "ltv_ocsp_timeout": self.ltv_ocsp_timeout_spin,
            "ltv_crl_timeout": self.ltv_crl_timeout_spin,
            "ltv_prefer_ocsp": self.ltv_prefer_ocsp_check,
            "archive_ts_enabled": self.archive_ts_enabled_check,
            "archive_ts_auto": self.archive_ts_auto_check,
            "archive_ts_tsa_urls": self.archive_ts_tsa_urls_edit,
            "audit_enabled": self.audit_enabled_check,
            "audit_retention_days": self.audit_retention_spin,
            "fips_mode_enabled": self.fips_mode_check,
            "fips_strict_mode": self.fips_strict_check,
            "healthcare_mode": self.healthcare_mode_check,
            "healthcare_session_timeout_minutes": self.healthcare_session_timeout_spin,
            "healthcare_max_sessions": self.healthcare_max_sessions_spin,
            "healthcare_emergency_duration_hours": self.healthcare_emergency_duration_spin,
            "healthcare_emergency_require_approval": self.healthcare_emergency_approval_check,
            "encryption_hipaa_mode": self.encryption_hipaa_check,
            "encryption_default_strength": self.encryption_strength_combo,
            "encryption_store_in_keyring": self.encryption_keyring_check,
            "encryption_default_allow_print": self.encryption_allow_print_check,
            "encryption_default_allow_copy": self.encryption_allow_copy_check,
            "encryption_output_suffix": self.encryption_output_suffix_edit,
            "argentine_compliance_enabled": self.argentine_enabled_check,
            "argentine_strict_mode": self.argentine_strict_check,
            "eidas_enabled": self.eidas_enabled_check,
            "eidas_enforce_qualified": self.eidas_enforce_qualified_check,
            "eidas_validation_mode": self.eidas_validation_mode_combo,
            "eidas_cache_days": self.eidas_cache_days_spin,
            "eidas_auto_update": self.eidas_auto_update_check,
            "remote_signing_enabled": self.remote_signing_enabled_check,
            "remote_signing_qtsp_preset": self.remote_signing_preset_combo,
            "remote_signing_service_url": self.remote_signing_service_edit,
            "remote_signing_authorize_url": self.remote_signing_authorize_edit,
            "remote_signing_token_url": self.remote_signing_token_edit,
            "remote_signing_client_id": self.remote_signing_client_id_edit,
            "remote_signing_timeout": self.remote_signing_timeout_spin,
            "remote_signing_verify_ssl": self.remote_signing_verify_ssl_check,
            "seal_enabled": self.seal_enabled_check,
            "seal_default_type": self.seal_type_combo,
            "seal_appearance": self.seal_appearance_combo,
            "seal_include_timestamp": self.seal_include_timestamp_check,
        }
        self._page_keys = [
            (
                "nss_db_path",
                "tsa_url",
                "tsa_username",
                "tsa_password",
                "theme",
                "language",
                "log_level",
                "recent_files_enabled",
                "recent_files_limit",
                "system_notifications_enabled",
            ),
            (
                "default_visible",
                "default_page",
                "signature_width_mm",
                "signature_height_mm",
                "signature_image_path",
                "qr_enabled",
                "qr_position",
                "signature_template",
                "output_suffix",
                "output_overwrite",
                "default_signature_reason",
                "default_signature_location",
                "default_signature_contact",
            ),
            (
                "pin_cache_enabled",
                "pin_cache_timeout_seconds",
                "remember_pkcs12_profiles",
                "p12_password_cache_enabled",
                "p12_password_cache_timeout_seconds",
                "validation_use_system_trust_store",
                "validation_allow_network",
                "validation_revocation_mode",
                "validation_network_timeout",
                "ltv_enabled",
                "ltv_fail_open",
                "ltv_ocsp_timeout",
                "ltv_crl_timeout",
                "ltv_prefer_ocsp",
                "archive_ts_enabled",
                "archive_ts_auto",
                "archive_ts_tsa_urls",
                "audit_enabled",
                "audit_retention_days",
                "fips_mode_enabled",
                "fips_strict_mode",
            ),
            (
                "healthcare_mode",
                "healthcare_session_timeout_minutes",
                "healthcare_max_sessions",
                "healthcare_emergency_duration_hours",
                "healthcare_emergency_require_approval",
                "encryption_hipaa_mode",
                "encryption_default_strength",
                "encryption_store_in_keyring",
                "encryption_default_allow_print",
                "encryption_default_allow_copy",
                "encryption_output_suffix",
            ),
            (
                "argentine_compliance_enabled",
                "argentine_strict_mode",
                "eidas_enabled",
                "eidas_enforce_qualified",
                "eidas_validation_mode",
                "eidas_cache_days",
                "eidas_auto_update",
                "eidas_eutl_territories",
                "remote_signing_enabled",
                "remote_signing_qtsp_preset",
                "remote_signing_service_url",
                "remote_signing_authorize_url",
                "remote_signing_token_url",
                "remote_signing_client_id",
                "remote_signing_timeout",
                "remote_signing_verify_ssl",
                "seal_enabled",
                "seal_default_type",
                "seal_appearance",
                "seal_include_timestamp",
            ),
        ]

    @staticmethod
    def _set_control_enabled(widget: QWidget, enabled: bool) -> None:
        widget.setEnabled(enabled)
        ancestor = widget.parentWidget()
        while ancestor is not None:
            if ancestor.objectName() == "settingRow":
                ancestor.setEnabled(enabled)
                break
            ancestor = ancestor.parentWidget()

    def _update_dependencies(self) -> None:
        control: QWidget
        tsa_remote = self.tsa_preset_combo.currentData() != ""
        for control in (
            self.tsa_url_edit,
            self.tsa_username_edit,
            self.tsa_password_edit,
            self.tsa_password_toggle,
        ):
            self._set_control_enabled(control, tsa_remote)

        self._set_control_enabled(self.recent_files_limit_spin, self.recent_files_check.isChecked())
        self._set_control_enabled(self.pin_cache_timeout_spin, self.pin_cache_check.isChecked())
        self._set_control_enabled(
            self.p12_password_cache_timeout_spin,
            self.p12_password_cache_check.isChecked(),
        )

        self._set_control_enabled(
            self.validation_network_timeout_spin,
            self.validation_allow_network_check.isChecked(),
        )

        ltv_on = self.ltv_enabled_check.isChecked()
        for control in (
            self.ltv_fail_open_check,
            self.ltv_ocsp_timeout_spin,
            self.ltv_crl_timeout_spin,
            self.ltv_prefer_ocsp_check,
        ):
            self._set_control_enabled(control, ltv_on)

        archive_on = self.archive_ts_enabled_check.isChecked()
        self._set_control_enabled(self.archive_ts_auto_check, archive_on)
        self._set_control_enabled(self.archive_ts_tsa_urls_edit, archive_on)
        self._set_control_enabled(self.audit_retention_spin, self.audit_enabled_check.isChecked())
        self._set_control_enabled(self.fips_strict_check, self.fips_mode_check.isChecked())
        self._update_signature_dependencies()

        healthcare_on = self.healthcare_mode_check.isChecked()
        for control in (
            self.healthcare_session_timeout_spin,
            self.healthcare_max_sessions_spin,
            self.healthcare_emergency_duration_spin,
            self.healthcare_emergency_approval_check,
        ):
            self._set_control_enabled(control, healthcare_on)

        encryption_on = self.encryption_hipaa_check.isChecked()
        for control in (
            self.encryption_strength_combo,
            self.encryption_keyring_check,
            self.encryption_allow_print_check,
            self.encryption_allow_copy_check,
            self.encryption_output_suffix_edit,
        ):
            self._set_control_enabled(control, encryption_on)

        eidas_on = self.eidas_enabled_check.isChecked()
        for control in (
            self.eidas_enforce_qualified_check,
            self.eidas_validation_mode_combo,
            self.eidas_cache_days_spin,
            self.eidas_auto_update_check,
        ):
            self._set_control_enabled(control, eidas_on)
        for check in self.eidas_territory_checks.values():
            check.setEnabled(eidas_on)
        self.eidas_territories_label.setEnabled(eidas_on)

        remote_on = self.remote_signing_enabled_check.isChecked()
        for control in (
            self.remote_signing_preset_combo,
            self.remote_signing_service_edit,
            self.remote_signing_authorize_edit,
            self.remote_signing_token_edit,
            self.remote_signing_client_id_edit,
            self.remote_signing_timeout_spin,
            self.remote_signing_verify_ssl_check,
        ):
            self._set_control_enabled(control, remote_on)

        seal_on = self.seal_enabled_check.isChecked()
        for control in (
            self.seal_type_combo,
            self.seal_appearance_combo,
            self.seal_include_timestamp_check,
        ):
            self._set_control_enabled(control, seal_on)

        self._set_control_enabled(
            self.argentine_strict_check, self.argentine_enabled_check.isChecked()
        )

    def _snapshot_state(self) -> tuple[dict[str, Any], tuple[Any, ...]]:
        updates = self.collect_updates()
        widget_states: list[Any] = []
        for widget in self._editable_widgets():
            if isinstance(widget, QCheckBox):
                widget_states.append((widget.objectName(), widget.isChecked()))
            elif isinstance(widget, QComboBox):
                widget_states.append(
                    (widget.objectName(), widget.currentData(), widget.currentText())
                )
            elif isinstance(widget, QSpinBox):
                widget_states.append((widget.objectName(), widget.value()))
            elif isinstance(widget, QLineEdit):
                widget_states.append((widget.objectName(), widget.text()))
            elif isinstance(widget, QPlainTextEdit):
                widget_states.append((widget.objectName(), widget.toPlainText()))
        for code, check in self.eidas_territory_checks.items():
            widget_states.append((code, check.isChecked()))
        return updates, tuple(widget_states)

    def _is_dirty(self) -> bool:
        if self._initial_state is None:
            return False
        return self._snapshot_state() != self._initial_state

    def _update_dirty_state(self) -> None:
        if self._initial_state is None:
            self.dirty_label.setVisible(False)
            return
        self.dirty_label.setVisible(self._is_dirty())

    @staticmethod
    def _default_widget_value_text(value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, Path):
            return str(value)
        if hasattr(value, "get_secret_value"):
            return str(value.get_secret_value())
        if isinstance(value, (list, tuple)):
            return "\n".join(str(item) for item in value)
        return str(value)

    def _apply_default_value(self, key: str, value: Any) -> None:
        if key == "eidas_eutl_territories":
            selected = set(value or [])
            for code, check in self.eidas_territory_checks.items():
                check.setChecked(code in selected if selected else True)
            return
        widget = self._setting_widgets.get(key)
        if widget is None:
            return
        if isinstance(widget, QCheckBox):
            widget.setChecked(bool(value))
        elif isinstance(widget, QSpinBox):
            widget.setValue(int(value))
        elif isinstance(widget, QComboBox):
            if key == "remote_signing_qtsp_preset":
                target = str(value) if str(value) in self._qtsp_preset_keys else "custom"
            else:
                target = "" if value is None else str(value)
            index = widget.findData(target)
            if index >= 0:
                widget.setCurrentIndex(index)
        elif isinstance(widget, QLineEdit):
            widget.setText(self._default_widget_value_text(value))
        elif isinstance(widget, QPlainTextEdit):
            widget.setPlainText(self._default_widget_value_text(value))

    def _reset_current_page(self) -> None:
        page_index = self.stack.currentIndex()
        if not 0 <= page_index < len(self._page_keys):
            return
        defaults = _default_settings_values()
        previous_sync = self._syncing_signature_controls
        if page_index == 1:
            self._syncing_signature_controls = True
        try:
            for key in self._page_keys[page_index]:
                if key in defaults:
                    self._apply_default_value(key, defaults[key])
            if page_index == 1:
                self._update_signature_helper()
        finally:
            self._syncing_signature_controls = previous_sync
        if page_index == 0:
            tsa_index = _tsa_preset_index(str(defaults.get("tsa_url", "") or ""))
            blocked = self.tsa_preset_combo.blockSignals(True)
            try:
                self.tsa_preset_combo.setCurrentIndex(tsa_index)
            finally:
                self.tsa_preset_combo.blockSignals(blocked)
        self._update_dependencies()
        self._update_dirty_state()

    def _on_theme_changed(self, _index: int = -1) -> None:
        theme = self._combo_value(self.theme_combo, "system")
        app = QApplication.instance()
        if isinstance(app, QApplication):
            self._apply_theme_after_save(app, theme)
        self._previewed_theme = theme

    def _restore_previewed_theme(self) -> None:
        if self._previewed_theme is None:
            return
        previous = self._applied_theme
        if self._previewed_theme != previous:
            app = QApplication.instance()
            if isinstance(app, QApplication):
                self._apply_theme_after_save(app, previous)
        self._previewed_theme = None

    def reject(self) -> None:
        if self._is_dirty():
            answer = QMessageBox.question(
                self,
                _("Unsaved Changes"),
                _("You have unsaved changes. Discard them and close?"),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No,
            )
            if answer != QMessageBox.StandardButton.Yes:
                return
        self._restore_previewed_theme()
        super().reject()

    # ------------------------------------------------------------------
    # Collection / persistence
    # ------------------------------------------------------------------
    def collect_updates(self) -> dict[str, Any]:
        """Return only the settings represented in the dialog."""
        selected_territories = sorted(
            code for code, check in self.eidas_territory_checks.items() if check.isChecked()
        )
        if len(selected_territories) in (0, len(self.eidas_territory_checks)):
            territories: list[str] = []
        else:
            territories = selected_territories

        password = self.tsa_password_edit.text()
        username = self.tsa_username_edit.text().strip()
        image_text = self.signature_image_edit.text().strip()
        nss_text = self.nss_path_edit.text().strip()
        nss_path = Path(nss_text) if nss_text else self.settings.nss_db_path
        preset_index = self.remote_signing_preset_combo.currentIndex()
        qtsp_key = (
            self._qtsp_preset_keys[preset_index]
            if 0 <= preset_index < len(self._qtsp_preset_keys)
            else ""
        )
        template_value = self.template_combo.currentData()
        template_name = "" if template_value is None else str(template_value)
        if template_name == TEXT_STAMP_VALUE:
            template_name = ""

        return {
            "nss_db_path": nss_path,
            "tsa_url": self.tsa_url_edit.text().strip(),
            "tsa_username": username or None,
            "tsa_password": password if password else None,
            "default_visible": self.default_visible_check.isChecked(),
            "default_page": self._combo_value(self.page_combo, "last"),
            "signature_width_mm": int(self.signature_width_spin.value()),
            "signature_height_mm": int(self.signature_height_spin.value()),
            "signature_image_path": Path(image_text) if image_text else None,
            "qr_enabled": self.qr_enabled_check.isChecked(),
            "qr_position": self._combo_value(self.qr_position_combo, "left"),
            "signature_template": template_name,
            "output_suffix": self.output_suffix_edit.text(),
            "output_overwrite": self.output_overwrite_check.isChecked(),
            "default_signature_reason": self.signature_reason_edit.text(),
            "default_signature_location": self.signature_location_edit.text(),
            "default_signature_contact": self.signature_contact_edit.text(),
            "pin_cache_enabled": self.pin_cache_check.isChecked(),
            "pin_cache_timeout_seconds": int(self.pin_cache_timeout_spin.value()),
            "remember_pkcs12_profiles": self.remember_pkcs12_profiles_check.isChecked(),
            "p12_password_cache_enabled": self.p12_password_cache_check.isChecked(),
            "p12_password_cache_timeout_seconds": int(self.p12_password_cache_timeout_spin.value()),
            "log_level": self._combo_value(self.log_level_combo, "INFO"),
            "theme": self._combo_value(self.theme_combo, "system"),
            "language": self._combo_value(self.language_combo, ""),
            "recent_files_enabled": self.recent_files_check.isChecked(),
            "recent_files_limit": int(self.recent_files_limit_spin.value()),
            "system_notifications_enabled": self.notifications_check.isChecked(),
            "validation_use_system_trust_store": (
                self.validation_use_system_trust_check.isChecked()
            ),
            "validation_allow_network": self.validation_allow_network_check.isChecked(),
            "validation_revocation_mode": self._combo_value(
                self.validation_revocation_mode_combo, "soft-fail"
            ),
            "validation_network_timeout": int(self.validation_network_timeout_spin.value()),
            "ltv_enabled": self.ltv_enabled_check.isChecked(),
            "ltv_fail_open": self.ltv_fail_open_check.isChecked(),
            "ltv_ocsp_timeout": int(self.ltv_ocsp_timeout_spin.value()),
            "ltv_crl_timeout": int(self.ltv_crl_timeout_spin.value()),
            "ltv_prefer_ocsp": self.ltv_prefer_ocsp_check.isChecked(),
            "archive_ts_enabled": self.archive_ts_enabled_check.isChecked(),
            "archive_ts_auto": self.archive_ts_auto_check.isChecked(),
            "archive_ts_tsa_urls": parse_archive_tsa_urls(
                self.archive_ts_tsa_urls_edit.toPlainText()
            ),
            "audit_enabled": self.audit_enabled_check.isChecked(),
            "audit_retention_days": int(self.audit_retention_spin.value()),
            "fips_mode_enabled": self.fips_mode_check.isChecked(),
            "fips_strict_mode": self.fips_strict_check.isChecked(),
            "healthcare_mode": self.healthcare_mode_check.isChecked(),
            "healthcare_session_timeout_minutes": int(self.healthcare_session_timeout_spin.value()),
            "healthcare_max_sessions": int(self.healthcare_max_sessions_spin.value()),
            "healthcare_emergency_duration_hours": int(
                self.healthcare_emergency_duration_spin.value()
            ),
            "healthcare_emergency_require_approval": (
                self.healthcare_emergency_approval_check.isChecked()
            ),
            "encryption_hipaa_mode": self.encryption_hipaa_check.isChecked(),
            "encryption_default_strength": self._combo_value(
                self.encryption_strength_combo, "aes256"
            ),
            "encryption_store_in_keyring": self.encryption_keyring_check.isChecked(),
            "encryption_default_allow_print": self.encryption_allow_print_check.isChecked(),
            "encryption_default_allow_copy": self.encryption_allow_copy_check.isChecked(),
            "encryption_output_suffix": self.encryption_output_suffix_edit.text(),
            "argentine_compliance_enabled": self.argentine_enabled_check.isChecked(),
            "argentine_strict_mode": self.argentine_strict_check.isChecked(),
            "eidas_enabled": self.eidas_enabled_check.isChecked(),
            "eidas_enforce_qualified": self.eidas_enforce_qualified_check.isChecked(),
            "eidas_validation_mode": self._combo_value(self.eidas_validation_mode_combo, "eutl"),
            "eidas_cache_days": int(self.eidas_cache_days_spin.value()),
            "eidas_auto_update": self.eidas_auto_update_check.isChecked(),
            "eidas_eutl_territories": territories,
            "remote_signing_enabled": self.remote_signing_enabled_check.isChecked(),
            "remote_signing_qtsp_preset": qtsp_key,
            "remote_signing_service_url": self.remote_signing_service_edit.text().strip(),
            "remote_signing_authorize_url": (self.remote_signing_authorize_edit.text().strip()),
            "remote_signing_token_url": self.remote_signing_token_edit.text().strip(),
            "remote_signing_client_id": self.remote_signing_client_id_edit.text().strip(),
            "remote_signing_timeout": int(self.remote_signing_timeout_spin.value()),
            "remote_signing_verify_ssl": self.remote_signing_verify_ssl_check.isChecked(),
            "seal_enabled": self.seal_enabled_check.isChecked(),
            "seal_default_type": self._combo_value(self.seal_type_combo, "advanced"),
            "seal_appearance": self._combo_value(self.seal_appearance_combo, "stamp"),
            "seal_include_timestamp": self.seal_include_timestamp_check.isChecked(),
        }

    def _reload_after_save(self) -> Any:
        """Reload settings, honoring monkeypatches on either module binding."""
        if reload_settings is not _ORIGINAL_RELOAD_SETTINGS:
            return reload_settings()
        store_reload = getattr(settings_store, "reload_settings", _ORIGINAL_RELOAD_SETTINGS)
        if store_reload is not _ORIGINAL_RELOAD_SETTINGS:
            return store_reload()
        return reload_settings()

    def _refresh_theme_icons(self) -> None:
        """Re-render theme-colored action and navigation icons."""
        icons.apply_icon(self.search_action, "search", tone="muted", size=16)
        for index in range(min(self.nav_list.count(), len(_NAV_ICONS))):
            item = self.nav_list.item(index)
            if item is not None:
                item.setIcon(icons.icon(_NAV_ICONS[index], tone="muted", size=18))

    def _apply_theme_after_save(self, app: QApplication, theme: str) -> None:
        """Apply theme, honoring monkeypatches on either module binding."""
        if apply_theme is not _ORIGINAL_APPLY_THEME:
            apply_theme(app, theme)
        else:
            theme_apply = getattr(gui_theme, "apply_theme", _ORIGINAL_APPLY_THEME)
            if theme_apply is not _ORIGINAL_APPLY_THEME:
                theme_apply(app, theme)
            else:
                apply_theme(app, theme)
        self._refresh_theme_icons()

    @staticmethod
    def _apply_log_level(level: str) -> None:
        if level not in _LOG_LEVEL_OPTIONS:
            return
        try:
            logger.remove()
            logger.add(sys.stderr, level=level)
        except Exception as exc:  # pragma: no cover - logging must never break save
            logger.debug(f"Could not apply log level: {exc}")

    def _set_dialog_status(self, message: str, *, error: bool = False) -> None:
        self.status_label.setText(message)
        self.status_label.setObjectName("errorText" if error else "caption")
        repolish(self.status_label)

    def _validate_output_suffix(self) -> bool:
        suffix = self.output_suffix_edit.text()
        if not suffix.strip():
            self._set_dialog_status(_("Output suffix cannot be empty"), error=True)
            self.output_suffix_edit.setFocus()
            return False
        try:
            sanitize_output_suffix(suffix)
        except PathTraversalError as exc:
            self._set_dialog_status(_("Invalid output suffix: {}").format(exc), error=True)
            self.output_suffix_edit.setFocus()
            return False
        return True

    def save(self) -> bool:
        """Persist dialog values and emit ``settings_saved``. Returns success."""
        if not self._validate_output_suffix():
            return False
        try:
            updates = self.collect_updates()
            settings_store.update_config_file(updates, self._config_path)
            new_settings = self._reload_after_save()
            app = QApplication.instance()
            theme = str(getattr(new_settings, "theme", updates.get("theme", "system")))
            if isinstance(app, QApplication) and theme != self._previewed_theme:
                self._apply_theme_after_save(app, theme)
            self._previewed_theme = None
            self._applied_theme = theme
            level = str(getattr(new_settings, "log_level", updates.get("log_level", "INFO")))
            self._apply_log_level(level)
            self.settings = new_settings
            self._initial_state = self._snapshot_state()
            self._update_dirty_state()
            self._set_dialog_status(_("Settings saved"))
            self.settings_saved.emit(new_settings)
            return True
        except Exception as exc:
            logger.error(f"Failed to save settings: {exc}")
            self._set_dialog_status(_("Failed to save settings"), error=True)
            QMessageBox.critical(
                self,
                _("Settings Error"),
                _("Failed to save settings:\n{}").format(exc),
            )
            return False

    def _on_apply_clicked(self) -> None:
        self.save()

    def _on_save_clicked(self) -> None:
        if self.save():
            self.accept()
