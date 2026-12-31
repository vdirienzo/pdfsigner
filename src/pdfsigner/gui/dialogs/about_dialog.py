"""About dialog for PDFSigner.

Shows application identity, version, license and legal notice in a clean
PySide6 dialog.
"""

from __future__ import annotations

import importlib.metadata

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSizePolicy,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.gui import icons
from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.widgets.ui_kit import brand_pixmap
from pdfsigner.i18n import _

APP_NAME = "PDFSigner"
FALLBACK_VERSION = "1.1.0"
WEBSITE_URL = "https://github.com/vdirienzo/pdfsigner"
DEVELOPER_NAME = "Homero Thompson del Lago del Terror"

LEGAL_NOTICE = (
    "LEGAL NOTICE\n\n"
    "This application does NOT issue or manage digital certificates. "
    "It only uses certificates provided by the user.\n\n"
    "For signatures with full legal validity under Argentine law "
    "(Ley 25.506), you must use a certificate from a licensed certifier "
    "(AFIP, RENAPER, Andreani, etc.).\n\n"
    "PDFSigner generates Digital Signatures (not Electronic Signatures) "
    "when used with certificates from licensed certifiers, providing "
    "full legal equivalence to handwritten signatures with reversed "
    "burden of proof.\n\n"
    "This software is provided 'as is' without warranty. "
    "Consult a legal professional for specific compliance requirements."
)


def _app_version() -> str:
    """Return the installed PDFSigner version or the fallback version."""
    try:
        return importlib.metadata.version("pdfsigner")
    except importlib.metadata.PackageNotFoundError:
        return FALLBACK_VERSION


class AboutDialog(QDialog):
    """Modal about dialog with version, credits, links and legal notice."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(_("About PDFSigner"))
        self.setModal(True)
        self.resize(520, 430)

        self.version = _app_version()
        self._build_ui()

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 16)
        root.setSpacing(10)

        # -- Identity hero card -----------------------------------------
        hero = QFrame(self)
        hero.setObjectName("aboutHero")
        hero_layout = QHBoxLayout(hero)
        hero_layout.setContentsMargins(14, 12, 14, 12)
        hero_layout.setSpacing(14)

        self.brand_tile = QLabel(hero)
        self.brand_tile.setObjectName("brandTile")
        self.brand_tile.setFixedSize(72, 72)
        self.brand_tile.setAlignment(Qt.AlignmentFlag.AlignCenter)
        pixmap = brand_pixmap(64)
        if not pixmap.isNull():
            self.brand_tile.setPixmap(pixmap)
        self.brand_tile.setAccessibleName(_("PDFSigner application icon"))
        hero_layout.addWidget(self.brand_tile, 0, Qt.AlignmentFlag.AlignVCenter)

        identity = QVBoxLayout()
        identity.setContentsMargins(0, 0, 0, 0)
        identity.setSpacing(3)

        title_row = QHBoxLayout()
        title_row.setContentsMargins(0, 0, 0, 0)
        title_row.setSpacing(8)

        self.title_label = QLabel(APP_NAME, hero)
        self.title_label.setObjectName("wordmark")
        title_row.addWidget(self.title_label)

        self.version_label = QLabel(
            _("Version {version}").format(version=self.version),
            hero,
        )
        self.version_label.setObjectName("versionPill")
        title_row.addWidget(self.version_label, 0, Qt.AlignmentFlag.AlignVCenter)
        title_row.addStretch(1)
        identity.addLayout(title_row)

        self.description_label = QLabel(
            _("Digital signature of PDFs with USB cryptographic tokens"),
            hero,
        )
        self.description_label.setObjectName("caption")
        self.description_label.setWordWrap(True)
        identity.addWidget(self.description_label)

        hero_layout.addLayout(identity, 1)
        root.addWidget(hero)

        # -- Concise metadata card --------------------------------------
        meta = QFrame(self)
        meta.setObjectName("card")
        meta_layout = QVBoxLayout(meta)
        meta_layout.setContentsMargins(12, 10, 12, 10)
        meta_layout.setSpacing(4)

        self.developer_label = QLabel(
            _("Developed by {developer}").format(developer=DEVELOPER_NAME),
            meta,
        )
        self.developer_label.setWordWrap(True)
        meta_layout.addWidget(self.developer_label)

        meta_footer = QHBoxLayout()
        meta_footer.setContentsMargins(0, 0, 0, 0)
        meta_footer.setSpacing(10)

        self.copyright_label = QLabel(_("© 2024-2026 PDFSigner Contributors"), meta)
        self.copyright_label.setObjectName("caption")
        meta_footer.addWidget(self.copyright_label)

        self.license_label = QLabel(_("Released under the MIT License."), meta)
        self.license_label.setObjectName("caption")
        meta_footer.addWidget(self.license_label)
        meta_footer.addStretch(1)
        meta_layout.addLayout(meta_footer)
        root.addWidget(meta)

        website_row = QHBoxLayout()
        website_row.setContentsMargins(0, 0, 0, 0)
        website_row.setSpacing(8)
        website_icon = IconLabel("globe", "accent", 16, self)
        website_row.addWidget(website_icon, 0, Qt.AlignmentFlag.AlignVCenter)
        self.website_label = QLabel(self)
        self.website_label.setObjectName("aboutWebsite")
        self.website_label.setTextFormat(Qt.TextFormat.RichText)
        self.website_label.setTextInteractionFlags(Qt.TextInteractionFlag.TextBrowserInteraction)
        self.website_label.setOpenExternalLinks(True)
        self.website_label.setAccessibleName(_("Project website"))
        self.website_label.setText(f'<a href="{WEBSITE_URL}">{WEBSITE_URL}</a>')
        website_row.addWidget(self.website_label, 1)
        root.addLayout(website_row)

        separator = QFrame(self)
        separator.setObjectName("separator")
        separator.setFrameShape(QFrame.Shape.NoFrame)
        separator.setFixedHeight(1)
        root.addWidget(separator)

        self.legal_title = QLabel(_("Legal Notice"), self)
        self.legal_title.setObjectName("dialogTitle")
        root.addWidget(self.legal_title)

        self.legal_text = QTextBrowser(self)
        self.legal_text.setObjectName("aboutLegalText")
        self.legal_text.setReadOnly(True)
        self.legal_text.setOpenExternalLinks(True)
        self.legal_text.setAccessibleName(_("Legal notice"))
        self.legal_text.setAccessibleDescription(_("Legal information about PDFSigner"))
        self.legal_text.setPlainText(_(LEGAL_NOTICE))
        self.legal_text.setSizePolicy(
            QSizePolicy.Policy.Expanding,
            QSizePolicy.Policy.Expanding,
        )
        self.legal_text.setMinimumHeight(110)
        root.addWidget(self.legal_text, 1)

        footer = QFrame(self)
        footer.setObjectName("dialogFooter")
        button_row = QHBoxLayout(footer)
        button_row.setContentsMargins(0, 12, 0, 0)
        button_row.setSpacing(8)
        button_row.addStretch(1)
        self.close_button = QPushButton(_("Close"), footer)
        self.close_button.setObjectName("ghostButton")
        self.close_button.setAccessibleName(_("Close"))
        icons.apply_icon(self.close_button, "x", tone="muted", size=16)
        self.close_button.setDefault(True)
        self.close_button.setAutoDefault(True)
        self.close_button.clicked.connect(self.accept)
        button_row.addWidget(self.close_button)
        root.addWidget(footer)

    @classmethod
    def show_about(cls, parent: QWidget | None = None) -> int:
        """Create and show the about dialog modally."""
        dialog = cls(parent)
        return dialog.exec()
