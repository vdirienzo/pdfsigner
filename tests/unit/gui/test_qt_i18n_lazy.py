"""Checks that GUI translations are evaluated lazily instead of at import time."""

from __future__ import annotations

import ast
import gettext
from pathlib import Path
from typing import Any

import pytest
from babel.messages.pofile import read_po

from pdfsigner import i18n
from pdfsigner.gui.dialogs import help_dialog
from pdfsigner.gui.dialogs import settings_dialog as sd
from pdfsigner.gui.dialogs import template_editor_dialog as ted
from pdfsigner.gui.widgets import file_list
from pdfsigner.gui.widgets.file_list import FileRowWidget, status_label

pytestmark = pytest.mark.gui

GUI_SOURCE_ROOT = Path(__file__).resolve().parents[3] / "src" / "pdfsigner" / "gui"
_TRANSLATION_CALLS = {"_", "ngettext"}


class _ImportTimeTranslationVisitor(ast.NodeVisitor):
    """Find translation calls that would execute while importing a module."""

    def __init__(self) -> None:
        self.violations: list[tuple[int, ast.Call]] = []

    @staticmethod
    def _call_name(node: ast.Call) -> str | None:
        func = node.func
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            return func.attr
        return None

    def visit_Call(self, node: ast.Call) -> None:
        if self._call_name(node) in _TRANSLATION_CALLS:
            self.violations.append((node.lineno, node))
        self.generic_visit(node)

    def _visit_function_signature(
        self,
        node: ast.FunctionDef | ast.AsyncFunctionDef,
    ) -> None:
        # Default arguments and decorators evaluate at import time; bodies do not.
        for default in (*node.args.defaults, *node.args.kw_defaults):
            if default is not None:
                self.visit(default)
        for decorator in node.decorator_list:
            self.visit(decorator)

    def visit_FunctionDef(self, node: ast.FunctionDef) -> None:
        self._visit_function_signature(node)

    def visit_AsyncFunctionDef(self, node: ast.AsyncFunctionDef) -> None:
        self._visit_function_signature(node)

    def visit_Lambda(self, node: ast.Lambda) -> None:
        # A lambda body only runs when the lambda is invoked.
        for default in (*node.args.defaults, *node.args.kw_defaults):
            if default is not None:
                self.visit(default)

    def visit_ClassDef(self, node: ast.ClassDef) -> None:
        for decorator in node.decorator_list:
            self.visit(decorator)
        for base in node.bases:
            self.visit(base)
        for keyword in node.keywords:
            self.visit(keyword.value)
        for child in node.body:
            self.visit(child)


def _module_level_translation_calls(source: str) -> list[tuple[int, str]]:
    tree = ast.parse(source)
    visitor = _ImportTimeTranslationVisitor()
    for statement in tree.body:
        visitor.visit(statement)
    return [(line, ast.unparse(call)) for line, call in visitor.violations]


def test_no_module_level_translation_calls_in_gui_sources() -> None:
    assert GUI_SOURCE_ROOT.is_dir()
    files = sorted(GUI_SOURCE_ROOT.rglob("*.py"))
    assert files
    offenders: list[str] = []
    for path in files:
        source = path.read_text(encoding="utf-8")
        relative = path.relative_to(GUI_SOURCE_ROOT.parents[2])
        for line, snippet in _module_level_translation_calls(source):
            offenders.append(f"{relative}:{line}: {snippet}")
    assert offenders == [], (
        "Module-level translation calls freeze the import-time language:\n" + "\n".join(offenders)
    )


@pytest.fixture
def preserve_translation() -> Any:
    """Restore the active translation catalog after changing languages."""
    previous = i18n._current_translation
    try:
        yield
    finally:
        i18n._current_translation = previous


def _help_msgids() -> list[str]:
    tree = ast.parse(Path(help_dialog.__file__).read_text(encoding="utf-8"))
    msgids: list[str] = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Name)
            and node.func.id == "_"
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, str)
        ):
            value = node.args[0].value
            if value not in msgids:
                msgids.append(value)
    return msgids


def test_help_html_uses_active_language(preserve_translation: Any) -> None:
    i18n.set_language("en")
    english = help_dialog.help_html()
    i18n.set_language("es")
    spanish = help_dialog.help_html()

    assert english != spanish
    assert "Add files" in english
    assert "Token not found" in english
    assert "Agregar archivos" in spanish
    assert "Token no encontrado" in spanish
    assert "PDFs cifrados" in spanish
    assert "Confiar en el emisor…" in spanish
    assert "Verificación de QR" in spanish


def test_help_strings_present_in_all_locale_catalogs() -> None:
    msgids = _help_msgids()
    assert msgids
    locales_dir = Path(help_dialog.__file__).resolve().parents[2] / "i18n" / "locales"
    for locale in i18n.SUPPORTED_LANGUAGES:
        mo_dir = locales_dir / locale / "LC_MESSAGES"
        po_path = mo_dir / "pdfsigner.po"
        mo_path = mo_dir / "pdfsigner.mo"
        with po_path.open("rb") as po_file:
            catalog = read_po(po_file, locale=locale)
        with mo_path.open("rb") as mo_file:
            translation = gettext.GNUTranslations(mo_file)
        for msgid in msgids:
            message = catalog.get(msgid)
            assert message is not None, f"{locale}.po missing help string: {msgid!r}"
            assert message.string, f"{locale}.po empty translation: {msgid!r}"
            assert msgid in translation._catalog, f"{locale}.mo missing help string: {msgid!r}"
            assert translation._catalog[msgid], f"{locale}.mo empty translation: {msgid!r}"


def test_status_label_and_file_row_translate_at_call_time(
    qapp: Any,
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    monkeypatch.setattr(file_list, "_", lambda text: f"XX[{text}]")

    assert status_label("signed") == "XX[Signed]"
    assert status_label("pending") == "XX[Ready]"
    assert status_label("custom-status") == "custom-status"

    row = FileRowWidget(tmp_path / "sample.pdf")
    try:
        assert row.status_badge.text() == "XX[Ready]"
        row.set_status("signed", "done")
        assert row.status_badge.text() == "XX[Signed]"
    finally:
        row.deleteLater()


def test_settings_option_builders_translate_on_call(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(sd, "_", lambda text: f"XX[{text}]")

    assert sd.tsa_preset_options()[0] == ("XX[Local time (no TSA)]", "")
    assert sd.theme_options()[0] == ("XX[System default]", "system")
    assert sd.page_options()[0] == ("XX[Last page]", "last")
    assert sd.qr_position_options()[0] == ("XX[Left side]", "left")
    assert sd.encryption_options()[1] == ("XX[AES-256 (Recommended)]", "aes256")
    assert sd.eidas_validation_modes()[0] == ("XX[EU Trusted List]", "eutl")
    assert sd.seal_types()[0] == ("XX[Basic]", "basic")
    assert sd.seal_appearances()[0] == ("XX[Invisible]", "invisible")


def test_predefined_fields_translate_on_call(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(ted, "_", lambda text: f"XX[{text}]")

    fields = ted.predefined_fields()
    assert fields[0] == ("XX[Signer name]", "{signer_name}")
    assert ("XX[Reason]", "{reason}") in fields


def test_receipt_ui_strings_present_in_all_locale_catalogs() -> None:
    msgids = [
        "Save verification receipt…",
        "Save a separate verification receipt PDF for the last verified signed file",
        "Save a separate verification receipt PDF for this signed document",
        "No verified signed output is available for a receipt",
        "Save verification receipt",
        "PDF files (*.pdf)",
        "Verification receipt not saved",
        "Could not save verification receipt: {}",
        "Verification receipt",
        "Verification receipt saved: {}",
        "Verification receipt skipped: signature was not verified",
        "Verification receipt not generated: path collides with another PDF",
        "Verification receipt not generated: path collides with the report path",
        "Verification receipt could not be generated: {}",
        "Verification receipt skipped: dry-run mode",
    ]
    locales_dir = Path(help_dialog.__file__).resolve().parents[2] / "i18n" / "locales"
    for locale in i18n.SUPPORTED_LANGUAGES:
        mo_dir = locales_dir / locale / "LC_MESSAGES"
        with (mo_dir / "pdfsigner.po").open("rb") as po_file:
            catalog = read_po(po_file, locale=locale)
        with (mo_dir / "pdfsigner.mo").open("rb") as mo_file:
            translation = gettext.GNUTranslations(mo_file)
        for msgid in msgids:
            message = catalog.get(msgid)
            assert message is not None, f"{locale}.po missing receipt string: {msgid!r}"
            assert message.string, f"{locale}.po empty receipt translation: {msgid!r}"
            assert msgid in translation._catalog, f"{locale}.mo missing receipt string: {msgid!r}"
            assert translation._catalog[msgid], f"{locale}.mo empty receipt translation: {msgid!r}"
