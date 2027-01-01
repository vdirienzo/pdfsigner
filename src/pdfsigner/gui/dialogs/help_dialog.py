"""Help dialog for PDFSigner.

Displays the user guide in a scrollable rich-text viewer. The document CSS is
generated from the active theme tokens at construction time so light and dark
themes stay readable without hard-coded colours in this module.
"""

from __future__ import annotations

from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QPalette, QShowEvent
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFrame,
    QHBoxLayout,
    QPushButton,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.gui import icons, theme
from pdfsigner.gui.components import IconLabel
from pdfsigner.gui.widgets.ui_kit import DialogHeader
from pdfsigner.i18n import _


def _help_css(tokens: dict[str, str]) -> str:
    """Build the document stylesheet from the active theme tokens."""
    lines = [
        "<style>",
        (
            "body { font-size: 13px; line-height: 150%; margin: 2px 6px; "
            f"color: {tokens['ink']}; font-family: 'IBM Plex Sans', sans-serif; }}"
        ),
        (
            "h1 { font-size: 23px; font-weight: 600; margin: 0 0 4px 0; "
            f"color: {tokens['ink']}; font-family: 'IBM Plex Serif', serif; }}"
        ),
        (
            "h2 { font-size: 16px; font-weight: 600; margin: 0; "
            f"color: {tokens['ink']}; font-family: 'IBM Plex Serif', serif; }}"
        ),
        "p { margin: 4px 0 8px 0; }",
        "ul, ol { margin: 4px 0 10px 0; }",
        "li { margin: 3px 0; }",
        "b { font-weight: 600; }",
        f"a {{ color: {tokens['accent']}; }}",
        "code, kbd { font-family: 'IBM Plex Mono', monospace; font-size: 12px; }",
        (
            "code { padding: 0 2px; "
            f"color: {tokens['ink']}; background-color: {tokens['surface_alt']}; }}"
        ),
        (
            "kbd { "
            f"color: {tokens['ink']}; background-color: {tokens['surface']}; "
            f"border: 1px solid {tokens['border_strong']}; padding: 1px 4px; }}"
        ),
        f".lead {{ margin: 0 0 16px 0; color: {tokens['muted']}; }}",
        f".footer {{ margin-top: 14px; color: {tokens['muted']}; }}",
        "</style>",
    ]
    return "\n".join(lines)


def _nss_location_hint() -> str:
    """Describe the default NSS database location for the current platform."""
    from pdfsigner.core.platform import is_windows, resolve_nss_db_path

    if is_windows():
        return _("Usually at <code>{}</code>. Configure it in Preferences.").format(
            resolve_nss_db_path()
        )
    return _("Usually at <code>~/.nss</code>. Configure it in Preferences.")


def _h2(title: str, accent: str) -> str:
    return (
        '<table width="100%" cellspacing="0" cellpadding="0"><tr>'
        f'<td style="padding-top: 18px; padding-bottom: 5px; '
        f'border-bottom: 1px solid {accent};">'
        f"<h2>{title}</h2></td></tr></table>"
    )


def _p(text: str) -> str:
    return f"<p>{text}</p>"


def _ul(*items: str) -> str:
    return "<ul>" + "".join(f"<li>{item}</li>" for item in items) + "</ul>"


def _ol(*items: str) -> str:
    return "<ol>" + "".join(f"<li>{item}</li>" for item in items) + "</ol>"


def _note(inner_html: str, tokens: dict[str, str]) -> str:
    return (
        '<table width="100%" cellspacing="0" cellpadding="0"><tr>'
        f'<td width="3" bgcolor="{tokens["accent"]}"></td><td width="12"></td>'
        f'<td style="padding-top: 7px; padding-bottom: 7px; '
        f'background-color: {tokens["accent_soft"]};">'
        f"{inner_html}</td></tr></table>"
    )


def help_html() -> str:
    """Build the help document as HTML using the active theme and translation."""
    tokens = theme.current_tokens()
    accent = tokens["accent"]
    sections: list[str] = []

    sections.append(f"<h1>{_('PDFSigner Help')}</h1>")
    sections.append(
        '<p class="lead">'
        + _(
            "A quick guide to signing documents, choosing signature options, "
            "validating results and solving common token issues."
        )
        + "</p>"
    )

    # What is PDFSigner?
    sections.append(_h2(_("What is PDFSigner?"), accent))
    sections.append(
        _p(
            _(
                "PDFSigner is an application for digitally signing PDF documents "
                "using a cryptographic USB token (such as SafeNet 5110)."
            )
        )
    )
    sections.append(_p(_("Digital signatures guarantee:")))
    sections.append(
        _ul(
            f"<b>{_('Authenticity')}:</b> {_('Confirms who signed the document')}",
            f"<b>{_('Integrity')}:</b> {_('Detects if the document was modified')}",
            f"<b>{_('Non-repudiation')}:</b> " + _("The signer cannot deny having signed"),
        )
    )

    # Requirements
    sections.append(_h2(_("Requirements"), accent))
    sections.append(_p(_("To sign documents you need:")))
    sections.append(
        _ol(
            f"<b>{_('Cryptographic USB token')}</b>: "
            + _("SafeNet 5110 or another compatible token, connected to the computer."),
            f"<b>{_('Digital certificate')}</b>: "
            + _("Installed on the token and issued by a valid certificate authority."),
            f"<b>{_('Token PIN')}</b>: "
            + _("Secret code to access the token. Never share it with anyone."),
            f"<b>{_('NSS database configured')}</b>: " + _nss_location_hint(),
        )
    )

    # How to sign a document?
    sections.append(_h2(_("How to sign a document?"), accent))
    sections.append(
        _ol(
            f"<b>{_('Add files')}:</b> "
            + _("Drag PDFs to the window or click Add PDFs… to choose files."),
            f"<b>{_('Configure options')}:</b> "
            + _(
                "Click Sign PDFs and choose a visible or invisible stamp. "
                "For a visible signature, select the page and position. Use "
                "'Custom (select in preview)...' or the Preview button to choose "
                "the exact stamp position on the PDF."
            ),
            f"<b>{_('Enter PIN')}:</b> "
            + _("Enter your token PIN and click Continue. The PIN is used only for this session."),
            f"<b>{_('Done')}:</b> "
            + _(
                "A new file is created as <code>document_signed.pdf</code>. "
                "The original is not modified."
            ),
        )
    )

    # Signature Options
    sections.append(_h2(_("Signature Options"), accent))
    sections.append(_p(f"<b>{_('Visible vs invisible signature')}</b>"))
    sections.append(
        _ul(
            f"<b>{_('VISIBLE signature')}:</b> "
            + _(
                "Shows a stamp or seal on the document, including the signer name "
                "and date. Useful for documents that will be printed."
            ),
            f"<b>{_('INVISIBLE signature')}:</b> "
            + _(
                "Not visible on the document, equally valid legally, "
                "and verified with a PDF viewer."
            ),
        )
    )
    sections.append(_p(f"<b>{_('Signature position')}</b>"))
    sections.append(
        _ul(
            _("Bottom right (default), top left/right, or center"),
            _("Automatic: finds free space"),
            _(
                "Custom: pick the exact position in a PDF preview by selecting "
                "'Custom (select in preview)...' or clicking Preview"
            ),
        )
    )
    sections.append(_p(f"<b>{_('Page')}</b>"))
    sections.append(
        _ul(_("Last page (default), first page, all pages, or specific pages (for example: 1,3,5)"))
    )

    # Validate Signatures
    sections.append(_h2(_("Validate Signatures"), accent))
    sections.append(_p(_("To verify if a PDF is correctly signed:")))
    sections.append(
        _ol(
            _("Add the signed PDF to the list."),
            _("Click Validate Signatures."),
            _(
                "Open the info button (View signature details) on a file row, or use "
                "View Certificate on a signature and review the certificate Details "
                "tabs: who signed, when it was signed, whether the document was "
                "modified, and the certificate status."
            ),
            _("Use Export Report to save the validation results."),
        )
    )
    sections.append(
        _note(
            _(
                "You can also open the PDF in Adobe Reader (Signatures panel), "
                "Okular (Properties &gt; Signatures), or Evince (File &gt; Properties)."
            ),
            tokens,
        )
    )

    # Troubleshooting
    sections.append(_h2(_("Troubleshooting"), accent))
    sections.append(_p(_("Common problems and quick fixes:")))
    sections.append(_p(f"<b>{_('Token not found')}</b>"))
    sections.append(
        _ul(
            _("Verify the USB token is connected."),
            _("Check the NSS configuration in Preferences."),
        )
    )
    sections.append(_p(f"<b>{_('Incorrect PIN')}</b>"))
    sections.append(
        _ul(
            _("Check the PIN and watch for Caps Lock."),
            _("After several attempts the token locks."),
        )
    )
    sections.append(_p(f"<b>{_('Protected PDF')}</b>"))
    sections.append(
        _note(
            _("The PDF has editing restrictions. Contact the document creator."),
            tokens,
        )
    )
    sections.append(_p(f"<b>{_('Timestamp error')}</b>"))
    sections.append(
        _ul(
            _("The TSA server may be unavailable. Check the internet connection."),
            _("Try 'Local time' in Preferences."),
        )
    )
    sections.append(_p(f"<b>{_('Missing visible signature')}</b>"))
    sections.append(
        _ul(
            _("Open the PDF in Adobe Reader to inspect signature fields."),
            _("Invisible signatures are valid but do not appear on the page."),
        )
    )

    # Legal Notice
    sections.append(_h2(_("Legal Notice"), accent))
    sections.append(_note(f"<b>{_('IMPORTANT INFORMATION')}</b>", tokens))
    sections.append(_p(f"<b>{_('Certificate Requirements')}</b>"))
    sections.append(
        _ul(
            _("PDFSigner does NOT issue digital certificates."),
            _("For full legal validity, use certificates from licensed certifiers."),
            _("Argentine law (Ley 25.506) requires licensed certifier certificates."),
        )
    )
    sections.append(_p(f"<b>{_('Licensed Certifiers (Argentina)')}</b>"))
    sections.append(
        _ul(
            _("Free: AFIP, RENAPER, FDR (Firma Digital Remota)"),
            _("Paid: Andreani, E-CERT, Certant, Escribanos CABA"),
        )
    )
    sections.append(_p(f"<b>{_('Signature Types')}</b>"))
    sections.append(
        _ul(
            _(
                "Digital Signature (with licensed cert): full legal validity, "
                "reversed burden of proof, equivalent to handwritten signature"
            ),
            _("Electronic Signature (other certs): limited validity, normal burden of proof"),
        )
    )
    sections.append(
        _p(
            _("More info:")
            + ' <a href="https://www.argentina.gob.ar/aaip">'
            + "https://www.argentina.gob.ar/aaip</a>"
        )
    )

    # About PDFSigner
    sections.append(_h2(_("About PDFSigner"), accent))
    sections.append(
        _p(_("PDFSigner is free and open source software, released under the MIT License."))
    )
    sections.append(
        _p(
            f"<b>{_('Repository')}:</b> "
            + '<a href="https://github.com/vdirienzo/pdfsigner">'
            + "https://github.com/vdirienzo/pdfsigner</a>"
        )
    )
    sections.append(
        _p(
            f"<b>{_('Report issues')}:</b> "
            + '<a href="https://github.com/vdirienzo/pdfsigner/issues">'
            + "https://github.com/vdirienzo/pdfsigner/issues</a>"
        )
    )
    sections.append(_p(_("Documentation and updates available on GitHub.")))
    sections.append(f'<p class="footer">{_("Built with Python, PySide6 and pyHanko.")}</p>')

    body = "\n".join(sections)
    return (
        '<!DOCTYPE html>\n<html>\n<head>\n<meta charset="utf-8">\n'
        f"{_help_css(tokens)}\n</head>\n<body>\n{body}\n</body>\n</html>"
    )


class HelpDialog(QDialog):
    """Modal help dialog with a scrollable rich-text user guide."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setWindowTitle(_("Help - PDFSigner"))
        self.setModal(True)
        self.resize(680, 720)
        self._rendered_tokens = theme.current_tokens()
        self._theme_refresh_timer = QTimer(self)
        self._theme_refresh_timer.setSingleShot(True)
        self._theme_refresh_timer.setInterval(0)
        self._theme_refresh_timer.timeout.connect(self._refresh_help_if_needed)
        self._build_ui()
        app = QApplication.instance()
        if isinstance(app, QApplication):
            app.paletteChanged.connect(self._on_palette_changed)

    def _build_ui(self) -> None:
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 18, 20, 14)
        root.setSpacing(12)

        header_row = QHBoxLayout()
        header_row.setContentsMargins(0, 0, 0, 0)
        header_row.setSpacing(12)
        self.header_icon = IconLabel("help", "accent", 26, self)
        header_row.addWidget(self.header_icon, 0, Qt.AlignmentFlag.AlignTop)
        self.header = DialogHeader(
            _("Help"),
            _("Quick guide to signing, validation and common token issues."),
            self,
        )
        header_row.addWidget(self.header, 1)
        root.addLayout(header_row)

        card = QFrame(self)
        card.setObjectName("card")
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(0, 0, 0, 0)
        card_layout.setSpacing(0)

        self.browser = QTextBrowser(card)
        self.browser.setObjectName("helpText")
        self.browser.setFrameShape(QFrame.Shape.NoFrame)
        self.browser.setReadOnly(True)
        self.browser.setOpenExternalLinks(True)
        self.browser.setAccessibleName(_("Help content"))
        self.browser.setAccessibleDescription(_("User guide for signing and validation"))
        self.browser.document().setDocumentMargin(18)
        html = help_html()
        self._rendered_tokens = theme.current_tokens()
        self.browser.setHtml(html)
        card_layout.addWidget(self.browser)
        root.addWidget(card, 1)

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

    def _on_palette_changed(self, _palette: QPalette) -> None:
        self._theme_refresh_timer.start()

    def _refresh_help_if_needed(self) -> None:
        tokens = theme.current_tokens()
        if tokens == self._rendered_tokens:
            return
        self._rendered_tokens = tokens
        self.browser.setHtml(help_html())

    def showEvent(self, event: QShowEvent) -> None:  # noqa: N802 - Qt override
        super().showEvent(event)
        self._refresh_help_if_needed()


def show_help(parent: QWidget | None = None) -> int:
    """Create and show the help dialog modally."""
    dialog = HelpDialog(parent)
    return dialog.exec()
