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

from pdfsigner import __version__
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
        f".caption {{ margin: 0 0 12px 0; color: {tokens['muted']}; font-size: 12px; }}",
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
    sections.append(f'<p class="caption">{_("Version {version}").format(version=__version__)}</p>')
    sections.append(
        '<p class="lead">'
        + _(
            "A quick guide to signing PDFs, choosing signature options, "
            "validating results and solving common problems."
        )
        + "</p>"
    )

    # What is PDFSigner?
    sections.append(_h2(_("What is PDFSigner?"), accent))
    sections.append(
        _p(
            _(
                "PDFSigner signs PDF documents with a PKCS#11/NSS cryptographic token or a "
                "PKCS#12 (.p12/.pfx) certificate file. It includes a PySide6 desktop app, "
                "a CLI and a REST API. Digital signatures confirm who signed a document, "
                "detect modifications, and provide non-repudiation."
            )
        )
    )

    # Requirements
    sections.append(_h2(_("Requirements"), accent))
    sections.append(
        _p(_("To sign documents you need either a hardware token or a PKCS#12 certificate:"))
    )
    sections.append(
        _ul(
            _(
                "Token (PKCS#11/NSS): a compatible hardware token (for example SafeNet "
                "eToken, YubiKey, Nitrokey, OpenSC or SoftHSM), its PIN, and an NSS "
                "database configured in Preferences."
            )
            + " "
            + _nss_location_hint(),
            _(
                "PKCS#12 certificate: a .p12/.pfx file and its password. No NSS database "
                "or token PIN is needed. The NSS database is only used for the token path, "
                "and dry-run mode simulates signing without a token or certificate."
            ),
        )
    )

    # How to sign a document?
    sections.append(_h2(_("How to sign a document?"), accent))
    sections.append(
        _ol(
            _(
                "Add files: drag PDFs to the window, press Ctrl+O or click Add PDFs…. "
                "Then choose credentials: press F5 and enter the token PIN, or click "
                "Import .p12… on the certificate card and enter the PKCS#12 password. "
                "The certificate card shows subject, issuer, serial, source and expiry."
            ),
            _(
                "Configure options: click Sign PDFs to choose a visible stamp or template, "
                "page, position (or custom placement in the preview), an existing /Sig "
                "field, appearance handling and optional reason, location and contact "
                "metadata."
            ),
            _(
                "Enter the PIN or certificate password. If the output file already exists, "
                "choose Save copy, Replace or Cancel. The signed file is written atomically "
                "and the original is not modified. By default it is named "
                "document_signed.pdf; configure the suffix and overwrite behavior in "
                "Preferences. Progress, cancellation, warnings and per-file results "
                "appear inline."
            ),
        )
    )

    # Signature Options
    sections.append(_h2(_("Signature Options"), accent))
    sections.append(
        _p(
            _(
                "Visible vs invisible signature — Visible adds a stamp or seal with the "
                "signer name, date and optional QR code; choose a built-in or custom "
                "template, or the text stamp without a template. Invisible adds no visible "
                "mark, is equally valid cryptographically and is checked by Validate "
                "Signatures."
            )
        )
    )
    sections.append(
        _p(
            _(
                "Templates and appearance — The selected template controls the stamp "
                "layout, size, image and QR code. The text stamp uses the width, height, "
                "image and QR preferences. QR can be overlaid on a template without its "
                "own QR layer."
            )
        )
    )
    sections.append(
        _p(
            _(
                "Page and position — Page: last (default), first, all, or a specific page "
                "number. With 'all', one cryptographic signature is applied and the other "
                "pages receive visual-only copies of the stamp. Position: automatic "
                "free-space placement or a named position (bottom right, bottom left, "
                "bottom center, top right, top left); use Custom (select in preview)… or "
                "Preview to place the stamp exactly."
            )
        )
    )
    sections.append(
        _p(
            _(
                "Existing signature fields — Choose an existing AcroForm /Sig field to fill "
                "it in place without adding a new field. Existing appearances are preserved "
                "unless you enable stamping, and field locks, seed values and rotation are "
                "respected."
            )
        )
    )

    # Encrypted PDFs
    sections.append(_h2(_("Encrypted PDFs"), accent))
    sections.append(
        _p(
            _(
                "Signing and validation both support password-protected PDFs. Enter the "
                "password when prompted; PDFSigner uses it only in memory and never writes "
                "it to logs. Permissions are enforced: filling an existing field requires "
                "form-filling permission and creating a new field requires modification "
                "permission, so use the owner password when a document is restricted. "
                "Validation prompts only for user-initiated validation; automatic scanning "
                "does not open dialogs. In the CLI, use pdfsigner validate --password-stdin "
                "or pdfsigner verify-qr --password-stdin and pipe the password on one line."
            )
        )
    )

    # QR verification
    sections.append(_h2(_("QR verification"), accent))
    sections.append(
        _p(
            _(
                "Visible signatures can include an offline-verifiable QR payload "
                "(pdfsigner://verify/1?...) that points to the signature field, certificate "
                "fingerprint and document hash. A QR code is only a locator, not proof by "
                "itself. Verify it with pdfsigner verify-qr signed.pdf --payload "
                "'pdfsigner://verify/1?...' or --qr-image qr.png (image decoding requires "
                "the optional qr extra with zxing-cpp). Legacy JSON QR codes are rejected "
                "as unverifiable."
            )
        )
    )

    # Validate Signatures
    sections.append(_h2(_("Validate Signatures"), accent))
    sections.append(
        _p(
            _(
                "To verify whether a PDF is correctly signed: add the signed PDF to the "
                "list, click Validate Signatures, open the info button (View signature "
                "details) on a file row or use View Certificate on a signature to review "
                "the certificate Details tabs, and use Export Report to save the results."
            )
        )
    )
    sections.append(
        _p(
            _(
                "Validation reports each signature's real PAdES format level (B-B, B-T, "
                "B-LT or B-LTA) by checking timestamps, the signature's own VRI/DSS evidence "
                "and archive timestamp coverage. Trust is reported separately: a signature "
                "can be intact but untrusted."
            )
        )
    )
    sections.append(
        _p(
            _(
                "PDFSigner loads native operating-system trust roots (Windows certificate "
                "stores, macOS keychains, and Linux bundles, p11-kit and certifi fallback) "
                "and keeps custom roots in its own store configured under Preferences → "
                "Security. Network revocation checks are opt-in and validation works offline "
                "by default."
            )
        )
    )
    sections.append(
        _p(
            _(
                "When a signature is intact but its issuer is not trusted, use Trust Issuer… "
                "in the validation dialog to review the issuer certificate and SHA-256 "
                "fingerprint, confirm it and add it to PDFSigner's own trust store (not the "
                "OS keychain); validation is refreshed automatically. Trust self-signed… in "
                "Preferences does the same for the signer certificate. After signing, the "
                "output is verified offline automatically and the result shows whether it "
                "is valid, trusted and its verified PAdES level; if verification is skipped "
                "or fails, a warning is shown instead of silently reporting success."
            )
        )
    )

    # Verification receipts
    sections.append(_h2(_("Verification receipts"), accent))
    sections.append(
        _p(
            _(
                "After a verified signature, use Save verification receipt… in the signing "
                "result or the validation dialog to save a separate one-page PDF receipt "
                "without modifying the signed file. It shows the signer, field, document "
                "SHA-256, trust status, verified PAdES level, warnings and an offline "
                "scope=file QR payload; a matching QR code or hash alone is not proof of "
                "validity."
            )
        )
    )
    sections.append(
        _p(
            _(
                "In the CLI pass --receipt to pdfsigner sign to create <output>_receipt.pdf "
                "next to each verified output; dry-run skips receipts with a warning. In the "
                "REST API set receipt=true and download GET /api/v1/sign/{id}/receipt when "
                "receipt_available is true. Receipt failures are warnings and never "
                "invalidate the signature."
            )
        )
    )

    # Output files
    sections.append(_h2(_("Output files"), accent))
    sections.append(
        _p(
            _(
                "Signed files use collision-safe unique names with the configured output "
                "suffix (default _signed). PDFSigner never silently overwrites an existing "
                "file: it creates file_signed (2).pdf, "
                "file_signed (3).pdf and so on, unless you choose Replace or pass "
                "--overwrite. Use --output-dir DIR to write elsewhere and --report PATH for "
                "a JSON results report. Output is committed atomically from a temporary "
                "file, so an interrupted write does not leave a partial signed PDF."
            )
        )
    )

    # Command line
    sections.append(_h2(_("Command line"), accent))
    sections.append(
        _p(
            _(
                "Sign: pdfsigner sign document.pdf [--visible] [--page last|first|all|N] "
                "[--template NAME] [--position auto|bottom_right|bottom_left|bottom_center|"
                "top_right|top_left] [--qr-code] [--field NAME] [--overwrite] [--tsa-url URL] "
                "[--output-dir DIR] [--report PATH] [--receipt] [--no-ltv] [--reason TEXT] "
                "[--location TEXT] [--contact TEXT] [--p12 FILE] [--password-file PATH|"
                "--password-stdin]. Other commands: pdfsigner validate "
                "[--password-stdin] file.pdf, pdfsigner verify-qr signed.pdf --payload ... "
                "(or --qr-image), pdfsigner list-certs, pdfsigner archive-ts, pdfsigner "
                "encrypt, pdfsigner decrypt, pdfsigner scan-pii, pdfsigner redact. Use "
                "--dry-run before the command to simulate signing."
            )
        )
    )

    sections.append(
        _p(
            _(
                "Batch signing plan: for multiple files the options dialog lists each "
                "file's target, placement and status so you can resolve choices, skip "
                "files and review predicted outputs/conflicts before Continue. In the "
                "CLI, --field auto resolves each PDF independently and --skip-blocked "
                "skips blocked or ambiguous files instead of aborting."
            )
        )
    )
    sections.append(
        _p(
            _(
                "Batch placement — By default, stamp placement applies to every file in "
                "the batch. Select a file and enable Customize this file to give only "
                "that file its own stamp template, page and position (including a custom "
                "position selected in the preview); other files keep the shared options. "
                "Uncheck it to return that file to the shared placement."
            )
        )
    )

    # Troubleshooting
    sections.append(_h2(_("Troubleshooting"), accent))
    sections.append(
        _ul(
            _(
                "Token not found: check that the token is connected, the token driver is "
                "installed and the NSS configuration in Preferences is correct."
            ),
            _(
                "Incorrect PIN: check the PIN and Caps Lock. After several wrong attempts "
                "the token may lock; contact your token provider to unlock it."
            ),
            _(
                "Encrypted PDF: PDFSigner supports password-protected PDFs for signing and "
                "validation. Enter the password when prompted; permissions are still "
                "enforced and the owner password may be required. Validation errors "
                "distinguish missing, incorrect and unsupported encryption."
            ),
            _(
                "Timestamp error: the TSA server may be unavailable or unreachable. Check "
                "the connection and the TSA URL in Preferences. A configured TSA that fails "
                "aborts the signing request instead of silently omitting the signature "
                "timestamp; archive timestamp failures are reported as warnings according "
                "to the LTV fail-open setting."
            ),
            _(
                "Missing visible signature: check that a visible stamp or template is "
                "selected and that the page/position or custom placement is on a page in "
                "the document. Invisible signatures are valid but do not appear on the "
                "page; use Validate Signatures to inspect them."
            ),
            _(
                "Untrusted signer: the signature is intact but the certificate chain is "
                "not trusted. Import the issuing CA or use Trust Issuer… / Trust "
                "self-signed…; network revocation or AIA fetching is opt-in."
            ),
        )
    )

    # Legal Notice
    sections.append(_h2(_("Legal Notice"), accent))
    sections.append(_note(f"<b>{_('IMPORTANT INFORMATION')}</b>", tokens))
    sections.append(
        _p(
            _(
                "PDFSigner does not issue digital certificates. For full legal validity, use "
                "certificates from licensed certifiers; Argentine law (Ley 25.506) requires "
                "licensed certifier certificates. Digital Signature (with licensed cert): "
                "full legal validity, reversed burden of proof, equivalent to handwritten "
                "signature. Electronic Signature (other certs): limited validity, normal "
                "burden of proof."
            )
        )
    )
    sections.append(
        _p(
            _(
                "Licensed Certifiers (Argentina): Free — AFIP, RENAPER, FDR (Firma Digital "
                "Remota); Paid — Andreani, E-CERT, Certant, Escribanos CABA."
            )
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
            f"<b>{_('Repository and issue tracker')}:</b> "
            + '<a href="https://github.com/vdirienzo/pdfsigner">'
            + "https://github.com/vdirienzo/pdfsigner</a> · "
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
