"""Tests for the PySide6 About, Help and Shortcuts dialogs."""

from __future__ import annotations

import re
from pathlib import Path

import pytest
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QAbstractItemView,
    QDialog,
    QLabel,
    QPushButton,
    QTextBrowser,
    QTreeWidget,
)

from pdfsigner import __version__
from pdfsigner.gui import theme
from pdfsigner.gui.dialogs import about_dialog, help_dialog, shortcuts_dialog
from pdfsigner.gui.dialogs.about_dialog import (
    APP_NAME,
    FALLBACK_VERSION,
    LEGAL_NOTICE,
    WEBSITE_URL,
    AboutDialog,
)
from pdfsigner.gui.dialogs.help_dialog import HelpDialog, help_html, show_help
from pdfsigner.gui.dialogs.shortcuts_dialog import (
    ShortcutsDialog,
    ShortcutsWindow,
    shortcut_groups,
    show_shortcuts,
)
from pdfsigner.i18n import _

pytestmark = pytest.mark.gui

HEX_COLOR_PATTERN = re.compile(r"#[0-9A-Fa-f]{6}")


def _expected_version() -> str:
    assert FALLBACK_VERSION == __version__
    return __version__


def _all_label_text(dialog: QDialog) -> str:
    return "\n".join(label.text() for label in dialog.findChildren(QLabel))


class TestAboutDialog:
    def test_metadata_and_layout(self, qapp):
        dialog = AboutDialog()
        try:
            assert dialog.isModal()
            assert dialog.windowTitle() == "About PDFSigner"
            assert dialog.width() == 520
            assert dialog.height() == 430

            text = _all_label_text(dialog)
            assert APP_NAME in text
            assert _expected_version() in dialog.version_label.text()
            assert "Digital signature of PDFs with USB cryptographic tokens" in text
            assert "MIT" in text
            assert "PDFSigner Contributors" in text
            assert "Homero Thompson del Lago del Terror" in text
        finally:
            dialog.deleteLater()

    def test_app_icon_and_typography_hierarchy(self, qapp):
        dialog = AboutDialog()
        try:
            assert dialog.brand_tile.objectName() == "brandTile"
            assert not dialog.brand_tile.pixmap().isNull()
            pixmap = dialog.brand_tile.pixmap()
            assert 56 <= max(pixmap.width(), pixmap.height()) <= 72
            assert dialog.brand_tile.accessibleName().strip()

            assert dialog.title_label.objectName() == "wordmark"
            assert dialog.description_label.objectName() == "caption"
            assert dialog.legal_title.objectName() == "dialogTitle"
            assert dialog.styleSheet() == ""
        finally:
            dialog.deleteLater()

    def test_website_link_opens_externally_with_tokenized_style(self, qapp):
        dialog = AboutDialog()
        try:
            assert WEBSITE_URL in dialog.website_label.text()
            assert "style=" not in dialog.website_label.text()
            assert dialog.website_label.objectName() == "aboutWebsite"
            assert dialog.website_label.openExternalLinks() is True
            assert (
                dialog.website_label.textInteractionFlags()
                & Qt.TextInteractionFlag.TextBrowserInteraction
            )
        finally:
            dialog.deleteLater()

    def test_legal_notice_is_scrollable_and_selectable(self, qapp):
        dialog = AboutDialog()
        try:
            legal = dialog.findChild(QTextBrowser, "aboutLegalText")
            assert legal is not None
            assert legal is dialog.legal_text
            plain = legal.toPlainText()
            assert plain == LEGAL_NOTICE
            assert "LEGAL NOTICE" in plain
            assert "does NOT issue or manage digital certificates" in plain
            assert "Ley 25.506" in plain
            assert "licensed certifier" in plain
            assert "without warranty" in plain
            assert legal.isReadOnly()
        finally:
            dialog.deleteLater()

    def test_legal_notice_is_translated_at_construction(self, qapp, monkeypatch):
        monkeypatch.setattr(about_dialog, "_", lambda text: f"T:{text}")
        dialog = AboutDialog()
        try:
            assert dialog.legal_text.toPlainText().startswith("T:LEGAL NOTICE")
        finally:
            dialog.deleteLater()

    def test_close_button_is_default(self, qapp):
        dialog = AboutDialog()
        try:
            assert isinstance(dialog.close_button, QPushButton)
            assert dialog.close_button.text() == "Close"
            assert dialog.close_button.objectName() == "ghostButton"
            assert dialog.close_button.isDefault()
            dialog.close_button.click()
            assert dialog.result() == QDialog.DialogCode.Accepted
        finally:
            dialog.deleteLater()

    def test_show_about_is_callable(self):
        assert callable(AboutDialog.show_about)

    def test_module_has_no_inline_hex_colors(self):
        source = Path(about_dialog.__file__).read_text(encoding="utf-8")
        assert HEX_COLOR_PATTERN.search(source) is None


class TestHelpDialog:
    def test_structure_and_development_stack(self, qapp):
        dialog = HelpDialog()
        try:
            assert dialog.isModal()
            assert dialog.windowTitle() == "Help - PDFSigner"
            assert dialog.width() == 680
            assert dialog.height() == 720

            browser = dialog.findChild(QTextBrowser, "helpText")
            assert browser is not None
            assert browser is dialog.browser
            assert browser.openExternalLinks() is True
            assert dialog.styleSheet() == ""

            plain = browser.toPlainText()
            assert f"Version {__version__}" in plain
            assert "PySide6" in plain
            assert "GTK" not in plain
            assert "Built with Python, PySide6 and pyHanko." in plain
            assert "https://github.com/vdirienzo/pdfsigner" in plain
            assert "Add PDFs…" in plain
            assert "'+' button" not in plain
        finally:
            dialog.deleteLater()

    def test_help_sections_are_present(self, qapp):
        dialog = HelpDialog()
        try:
            text = dialog.browser.toPlainText()
            for heading in (
                "What is PDFSigner?",
                "Requirements",
                "How to sign a document?",
                "Signature Options",
                "Encrypted PDFs",
                "QR verification",
                "Validate Signatures",
                "Output files",
                "Command line",
                "Troubleshooting",
                "Legal Notice",
                "About PDFSigner",
            ):
                assert heading in text

            assert "Sign" in text
            assert "visible" in text.lower()
            assert "invisible" in text.lower()
            assert "page" in text.lower()
            assert "position" in text.lower()
            assert "Custom (select in preview)" in text
            assert "Preview" in text
            assert "Validate" in text
            assert "View signature details" in text
            assert "View Certificate" in text
            assert "Details" in text
            assert "Export Report" in text
            assert "Token not found" in text
            assert "Incorrect PIN" in text
            assert "Encrypted PDF" in text
            assert "Timestamp error" in text
            assert "Missing visible signature" in text
            assert "PKCS#12" in text
            assert "NSS" in text
            assert "/Sig" in text
            assert "_signed" in text
            assert "file_signed (2).pdf" in text
            assert "Trust Issuer" in text
            assert "Customize this file" in text
            assert "Batch placement" in text
            assert "verify-qr" in text
            assert "Legacy JSON" in text
            assert "Local time" not in text
            assert "Contact the document creator" not in text
            assert "Adobe Reader" not in text
        finally:
            dialog.deleteLater()

    def test_help_html_is_built_lazily(self, monkeypatch):
        assert not hasattr(help_dialog, "HTML_CONTENT")
        monkeypatch.setattr(help_dialog, "_", lambda text: f"XLATE[{text}]")
        html = help_html()
        assert "XLATE[What is PDFSigner?]" in html
        assert "XLATE[Validate Signatures]" in html
        assert "PySide6" in html
        assert "GTK" not in html
        assert "helpText" not in html

    def test_help_stylesheet_uses_current_theme_tokens(self):
        tokens = theme.current_tokens()
        html = help_html()
        assert "<style>" in html
        assert tokens["accent"] in html
        assert tokens["border_strong"] in html
        assert tokens["surface_alt"] in html

    def test_module_has_no_inline_hex_colors(self):
        source = Path(help_dialog.__file__).read_text(encoding="utf-8")
        assert HEX_COLOR_PATTERN.search(source) is None

    def test_close_button_and_show_helper(self, qapp):
        dialog = HelpDialog()
        try:
            assert dialog.close_button.text() == "Close"
            assert dialog.close_button.objectName() == "ghostButton"
            assert dialog.close_button.isDefault()
            dialog.close_button.click()
            assert dialog.result() == QDialog.DialogCode.Accepted
        finally:
            dialog.deleteLater()
        assert callable(show_help)


class TestShortcutsDialog:
    def test_shortcuts_data_matches_expected_mapping(self):
        expected = [
            (
                _("Files"),
                [
                    (_("Open PDFs"), "Ctrl+O"),
                    (_("Sign PDFs"), "Ctrl+S"),
                    (_("Validate signatures"), "Ctrl+Shift+V"),
                    (_("Clear file list"), "Ctrl+L"),
                    (_("Refresh certificates"), "F5"),
                ],
            ),
            (
                _("Application"),
                [
                    (_("Preferences"), "Ctrl+,"),
                    (_("Keyboard Shortcuts"), "Ctrl+?"),
                    (_("Help"), "F1"),
                    (_("Quit"), "Ctrl+Q"),
                ],
            ),
        ]
        groups = shortcut_groups()
        assert groups == expected
        assert not hasattr(shortcuts_dialog, "SHORTCUTS")
        sequences = [seq for _, entries in groups for _, seq in entries]
        assert len(sequences) == len(set(sequences))
        assert "Delete" not in sequences
        assert "About PDFSigner" not in {
            description for _, entries in groups for description, _ in entries
        }

    def test_shortcut_groups_are_built_lazily(self, monkeypatch):
        monkeypatch.setattr(shortcuts_dialog, "_", lambda text: f"XLATE[{text}]")
        groups = shortcut_groups()
        assert groups[0][0] == "XLATE[Files]"
        assert groups[1][0] == "XLATE[Application]"
        assert groups[0][1][0][0] == "XLATE[Open PDFs]"

    def test_tree_rows_match_shortcuts_data(self, qapp):
        dialog = ShortcutsDialog()
        try:
            assert dialog.isModal()
            assert dialog.windowTitle() == "Keyboard Shortcuts"
            assert ShortcutsWindow is ShortcutsDialog
            assert dialog.styleSheet() == ""
            assert dialog.shortcuts == shortcut_groups()

            tree = dialog.findChild(QTreeWidget, "shortcutsTree")
            assert tree is not None
            assert tree is dialog.tree
            assert tree.columnCount() == 2
            assert tree.editTriggers() == QAbstractItemView.EditTrigger.NoEditTriggers
            assert tree.selectionMode() == QAbstractItemView.SelectionMode.NoSelection
            assert tree.topLevelItemCount() == len(shortcut_groups())

            rows: list[tuple[str, str, str]] = []
            for group_index, (group_name, entries) in enumerate(shortcut_groups()):
                group_item = tree.topLevelItem(group_index)
                assert group_item.text(0) == group_name
                assert group_item.childCount() == len(entries)
                for child_index, (description, sequence) in enumerate(entries):
                    child = group_item.child(child_index)
                    assert child.text(0) == description
                    assert child.text(1) == sequence
                    rows.append((group_name, child.text(0), child.text(1)))

            sequences = {sequence for _, _, sequence in rows}
            for expected_sequence in (
                "Ctrl+O",
                "Ctrl+S",
                "Ctrl+Shift+V",
                "Ctrl+L",
                "F5",
                "Ctrl+,",
                "Ctrl+?",
                "F1",
                "Ctrl+Q",
            ):
                assert expected_sequence in sequences
            assert "Delete" not in sequences

            assert dialog.close_button.text() == "Close"
            assert dialog.close_button.objectName() == "ghostButton"
            assert dialog.close_button.isDefault()
            dialog.close_button.click()
            assert dialog.result() == QDialog.DialogCode.Accepted
        finally:
            dialog.deleteLater()
        assert callable(show_shortcuts)

    def test_module_has_no_inline_hex_colors(self):
        source = Path(shortcuts_dialog.__file__).read_text(encoding="utf-8")
        assert HEX_COLOR_PATTERN.search(source) is None
