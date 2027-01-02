"""Tests for pure signature options helpers and the Qt options dialog."""

from __future__ import annotations

import re
import threading
import time
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import fitz
import pytest
from PySide6.QtCore import QBuffer, QByteArray, QCoreApplication, QEvent, QIODevice, QPoint
from PySide6.QtWidgets import QDialog

from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.signer.signature_fields import SignatureFieldInfo, list_signature_fields
from pdfsigner.gui import signature_options as options_mod
from pdfsigner.gui.dialogs import signature_options_dialog as dialog_mod
from pdfsigner.gui.dialogs.signature_options_dialog import SignatureOptionsDialog
from pdfsigner.gui.signature_options import (
    TEXT_STAMP_VALUE,
    SignatureOptionsResult,
    build_signature_appearance,
    coerce_named_preference,
    format_signature_field_info,
    get_field_choices,
    get_page_choices,
    get_position_choices,
    get_template_choices,
    intersect_signature_fields,
    resolve_template_dimensions,
)
from pdfsigner.gui.widgets import signature_preview_panel as preview_panel_mod
from pdfsigner.gui.widgets.signature_preview_panel import SignaturePreviewPanel
from tests.fixtures.form_pdf import create_pdf_with_fields

pytestmark = pytest.mark.gui


def _settings(**overrides):
    values = {
        "signature_template": "default",
        "default_signature_reason": "",
        "default_signature_location": "",
        "default_signature_contact": "",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.fixture
def preview_dialog_cls(monkeypatch):
    instances: list[SimpleNamespace] = []

    class FakePreviewDialog:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.shown = False
            instances.append(self)

        def show(self) -> None:
            self.shown = True

    monkeypatch.setattr(dialog_mod, "PositionPreviewDialog", FakePreviewDialog)
    return instances


class FakePreviewDialog:
    def __init__(self, **kwargs):
        self.kwargs = kwargs
        self.shown = False

    def show(self) -> None:
        self.shown = True


class TestPureHelpers:
    def test_signature_options_result_metadata_properties(self):
        appearance = SignatureAppearance()
        result = SignatureOptionsResult(
            appearance=appearance,
            template="default",
            metadata={"reason": "Approve", "location": "Madrid", "contact_info": "a@b.c"},
        )
        assert result.reason == "Approve"
        assert result.location == "Madrid"
        assert result.contact_info == "a@b.c"

        empty = SignatureOptionsResult(appearance=appearance, template="")
        assert empty.reason == ""
        assert empty.location == ""
        assert empty.contact_info == ""

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (None, PositionPreference.AUTO),
            ("", PositionPreference.AUTO),
            ("custom", PositionPreference.AUTO),
            ("not-a-position", PositionPreference.AUTO),
            ("auto", PositionPreference.AUTO),
            ("bottom_right", PositionPreference.BOTTOM_RIGHT),
            ("bottom_left", PositionPreference.BOTTOM_LEFT),
            ("bottom_center", PositionPreference.BOTTOM_CENTER),
            ("top_right", PositionPreference.TOP_RIGHT),
            ("top_left", PositionPreference.TOP_LEFT),
        ],
    )
    def test_coerce_named_preference(self, value, expected):
        assert coerce_named_preference(value) is expected

    def test_resolve_template_dimensions_uses_template_or_fallback(self, monkeypatch):
        seen: list[str] = []

        def fake_load(name: str):
            seen.append(name)
            if name == "custom_size":
                return SimpleNamespace(width_mm=70, height_mm=25)
            if name == "broken":
                raise RuntimeError("cannot load")
            if name == "bad_dims":
                return SimpleNamespace(width_mm="wide", height_mm=20)
            return None

        monkeypatch.setattr(options_mod, "load_template", fake_load)

        assert resolve_template_dimensions("custom_size", 50, 20) == (70.0, 25.0)
        assert resolve_template_dimensions("", 50, 20) == (50.0, 20.0)
        assert resolve_template_dimensions("missing", 44, 22) == (44.0, 22.0)
        assert resolve_template_dimensions("broken", 44, 22) == (44.0, 22.0)
        assert resolve_template_dimensions("bad_dims", 44, 22) == (44.0, 22.0)
        assert seen == ["custom_size", "missing", "broken", "bad_dims"]

    def test_build_signature_appearance_preserves_fields_and_custom_position(self):
        default = SignatureAppearance(
            visible=True,
            page="first",
            width_mm=44,
            height_mm=22,
            position_preference=PositionPreference.BOTTOM_LEFT,
            image_path=Path("/files/seal.png"),
            show_date=False,
            show_name=False,
            qr_enabled=True,
            qr_position="right",
        )
        position = CustomPosition(0.25, 0.75)

        result = build_signature_appearance(
            default, "corporate", "2", "custom", position, 60.0, 25.0
        )
        assert result.visible is True
        assert result.page == "2"
        assert result.width_mm == 60.0
        assert result.height_mm == 25.0
        assert result.position_preference is PositionPreference.CUSTOM
        assert result.custom_position == position
        assert result.template == "corporate"
        assert result.image_path is None
        assert result.show_date is False
        assert result.show_name is False
        assert result.qr_enabled is True
        assert result.qr_position == "right"
        assert default.position_preference is PositionPreference.BOTTOM_LEFT
        assert default.custom_position is None
        assert default.width_mm == 44

        named = build_signature_appearance(
            default, "corporate", "3", "top_right", position, 60.0, 25.0
        )
        assert named.position_preference is PositionPreference.TOP_RIGHT
        assert named.custom_position is None
        assert named.page == "3"

        invisible = build_signature_appearance(default, "", "first", "custom", position, 70.0, 30.0)
        assert invisible.visible is False
        assert invisible.page == "last"
        assert invisible.custom_position is None
        assert invisible.position_preference is not PositionPreference.CUSTOM
        assert invisible.width_mm == 44
        assert invisible.height_mm == 22
        assert invisible.template == ""
        assert invisible.image_path == Path("/files/seal.png")
        assert invisible.show_date is False
        assert invisible.qr_enabled is True

        blank_page = build_signature_appearance(
            default, "corporate", "", "bottom_center", None, 60.0, 25.0
        )
        assert blank_page.page == "last"
        assert blank_page.position_preference is PositionPreference.BOTTOM_CENTER

        with pytest.raises(ValueError):
            build_signature_appearance(default, "corporate", "last", "custom", None, 60.0, 25.0)

    def test_build_signature_appearance_text_stamp_is_visible_without_template(self):
        default = SignatureAppearance(
            visible=False,
            width_mm=44,
            height_mm=22,
            image_path=Path("/files/seal.png"),
            qr_enabled=True,
        )

        result = build_signature_appearance(
            default,
            TEXT_STAMP_VALUE,
            "first",
            "top_left",
            None,
            70.0,
            30.0,
            visible=True,
        )

        assert result.visible is True
        assert result.template == ""
        assert result.page == "first"
        assert result.width_mm == 70.0
        assert result.height_mm == 30.0
        assert result.image_path == Path("/files/seal.png")
        assert result.qr_enabled is True
        assert result.position_preference is PositionPreference.TOP_LEFT

    def test_build_signature_appearance_empty_template_with_visible_true_is_text_stamp(self):
        default = SignatureAppearance(visible=True)

        result = build_signature_appearance(
            default,
            "",
            "last",
            "auto",
            None,
            55.0,
            21.0,
            visible=True,
        )

        assert result.visible is True
        assert result.template == ""
        assert result.width_mm == 55.0
        assert result.height_mm == 21.0

    def test_build_signature_appearance_explicit_dimensions_override_template(self):
        default = SignatureAppearance(visible=True)

        result = build_signature_appearance(default, "corporate", "last", "auto", None, 44.0, 22.0)

        assert result.template == "corporate"
        assert result.width_mm == 44.0
        assert result.height_mm == 22.0

    def test_build_signature_appearance_template_qr_overrides_and_clears_image(self):
        default = SignatureAppearance(
            visible=True,
            image_path=Path("/files/seal.png"),
            qr_enabled=False,
        )

        qr_template = build_signature_appearance(
            default, "with_qr", "last", "auto", None, 70.0, 25.0
        )
        assert qr_template.template == "with_qr"
        assert qr_template.width_mm == 70.0
        assert qr_template.height_mm == 25.0
        assert qr_template.qr_enabled is True
        assert qr_template.image_path is None

        raw_qr = replace(default, qr_enabled=True)
        plain_template = build_signature_appearance(
            raw_qr, "corporate", "last", "auto", None, 60.0, 25.0
        )
        assert plain_template.template == "corporate"
        assert plain_template.qr_enabled is True
        assert plain_template.image_path is None

    def test_get_template_choices_labels_and_user_suffix(self, monkeypatch):
        monkeypatch.setattr(
            "pdfsigner.core.signature.list_all_templates",
            lambda: [
                ("default", "builtin"),
                ("corporate", "builtin"),
                ("minimal", "builtin"),
                ("with_qr", "builtin"),
                ("my_style", "user"),
            ],
        )
        choices = get_template_choices()
        assert choices[0] == ("", "Invisible (metadata only)")
        assert choices[1] == (TEXT_STAMP_VALUE, "Text stamp (no template)")
        by_id = dict(choices)
        assert by_id["default"] == "Default (simple text)"
        assert by_id["corporate"] == "Corporate"
        assert by_id["minimal"] == "Minimal"
        assert by_id["with_qr"] == "With QR Code"
        assert by_id["my_style"] == "My Style (custom)"

    def test_get_template_choices_handles_import_error(self, monkeypatch):
        def fail():
            raise ImportError("boom")

        monkeypatch.setattr("pdfsigner.core.signature.list_all_templates", fail)
        assert get_template_choices() == [
            ("", "Invisible (metadata only)"),
            (TEXT_STAMP_VALUE, "Text stamp (no template)"),
        ]

    def test_page_and_position_choices_contain_all_ids(self):
        assert [value for value, _label in get_page_choices()] == [
            "last",
            "first",
            "all",
            "custom",
        ]
        assert [value for value, _label in get_position_choices()] == [
            "auto",
            "bottom_right",
            "bottom_left",
            "bottom_center",
            "top_right",
            "top_left",
            "custom",
        ]


class TestSignatureOptionsDialog:
    def _make_dialog(self, **kwargs) -> SignatureOptionsDialog:
        kwargs.setdefault("settings", _settings())
        return SignatureOptionsDialog(**kwargs)

    def test_template_choices_include_invisible(self, qapp):
        dialog = self._make_dialog()
        assert dialog.template_combo.findData("") == 0
        assert dialog.template_combo.itemText(0) == "Invisible (metadata only)"
        assert dialog.get_selected_template() == "default"
        assert dialog.isModal()
        assert dialog.windowTitle() == "Signature Options"

    def test_invisible_template_hides_controls_and_resets_custom(self, qapp):
        default = SignatureAppearance(
            visible=True,
            width_mm=44,
            height_mm=22,
            position_preference=PositionPreference.CUSTOM,
            custom_position=CustomPosition(0.3, 0.7),
            show_date=False,
            image_path=Path("/files/seal.png"),
        )
        dialog = self._make_dialog(default_appearance=default)
        assert dialog._custom_position == CustomPosition(0.3, 0.7)
        assert dialog.position_combo.currentData() == "custom"

        invisible_index = dialog.template_combo.findData("")
        dialog.template_combo.setCurrentIndex(invisible_index)

        assert dialog._custom_position is None
        assert dialog.position_combo.currentData() != "custom"
        assert dialog.page_label.isHidden()
        assert dialog.page_combo.isHidden()
        assert dialog.pos_label.isHidden()
        assert dialog.position_combo.isHidden()
        assert dialog.preview_button.isHidden()
        assert dialog.position_summary_label.isHidden()

        appearance = dialog.get_appearance()
        assert appearance.visible is False
        assert appearance.page == "last"
        assert appearance.custom_position is None
        assert appearance.position_preference is not PositionPreference.CUSTOM
        assert appearance.width_mm == 44
        assert appearance.height_mm == 22
        assert appearance.show_date is False
        assert appearance.image_path == Path("/files/seal.png")

        visible_index = dialog.template_combo.findData("default")
        dialog.template_combo.setCurrentIndex(visible_index)
        assert not dialog.page_combo.isHidden()
        assert not dialog.position_combo.isHidden()
        assert not dialog.preview_button.isHidden()

    def test_custom_page_selection_toggles_entry_and_resolves_spec(self, qapp):
        default = SignatureAppearance(visible=True, page="first")
        dialog = self._make_dialog(default_appearance=default)

        assert dialog.custom_page_entry.isHidden()
        assert dialog.custom_label.isHidden()

        dialog.page_combo.setCurrentIndex(dialog.page_combo.findData("custom"))
        assert not dialog.custom_page_entry.isHidden()
        assert not dialog.custom_label.isHidden()
        assert dialog.custom_page_entry.placeholderText() == "e.g., 1,3,5 or 1-3"

        dialog.custom_page_entry.setText(" 2-4 ")
        assert dialog.get_appearance().page == "2-4"

        dialog.custom_page_entry.setText("   ")
        assert dialog.get_appearance().page == "last"

        dialog.page_combo.setCurrentIndex(dialog.page_combo.findData("all"))
        assert dialog.custom_page_entry.isHidden()
        assert dialog.custom_label.isHidden()
        assert dialog.get_appearance().page == "all"

    def test_default_custom_page_is_prefilled(self, qapp):
        default = SignatureAppearance(visible=True, page="1,3")
        dialog = self._make_dialog(default_appearance=default)
        assert dialog.page_combo.currentData() == "custom"
        assert dialog.custom_page_entry.text() == "1,3"
        assert not dialog.custom_page_entry.isHidden()

    def test_metadata_getters_strip_and_get_result(self, qapp):
        settings = _settings(
            default_signature_reason="  Approve invoice  ",
            default_signature_location="  Madrid  ",
            default_signature_contact="  user@example.com  ",
        )
        dialog = self._make_dialog(settings=settings)
        assert dialog.reason_entry.text() == "  Approve invoice  "
        assert dialog.location_entry.text() == "  Madrid  "
        assert dialog.contact_entry.text() == "  user@example.com  "

        dialog.reason_entry.setText("  I approve  ")
        dialog.location_entry.setText("  Buenos Aires  ")
        dialog.contact_entry.setText("  signer@example.com  ")

        metadata = dialog.get_signature_metadata()
        assert metadata == {
            "reason": "I approve",
            "location": "Buenos Aires",
            "contact_info": "signer@example.com",
        }

        result = dialog.get_result()
        assert isinstance(result, SignatureOptionsResult)
        assert result.appearance == dialog.get_appearance()
        assert result.template == "default"
        assert result.metadata == metadata
        assert result.reason == "I approve"

    def test_template_page_and_position_combos_drive_appearance(self, qapp):
        default = SignatureAppearance(
            visible=True,
            template="default",
            page="first",
            width_mm=44,
            height_mm=22,
            position_preference=PositionPreference.BOTTOM_LEFT,
            show_date=False,
            qr_position="right",
        )
        dialog = self._make_dialog(default_appearance=default)
        assert dialog.template_combo.currentData() == "default"
        assert dialog.page_combo.currentData() == "first"
        assert dialog.position_combo.currentData() == "bottom_left"

        appearance = dialog.get_appearance()
        assert appearance.visible is True
        assert appearance.page == "first"
        assert appearance.width_mm == 50.0
        assert appearance.height_mm == 20.0
        assert appearance.position_preference is PositionPreference.BOTTOM_LEFT
        assert appearance.custom_position is None
        assert appearance.show_date is False
        assert appearance.qr_position == "right"

        dialog.template_combo.setCurrentIndex(dialog.template_combo.findData("corporate"))
        dialog.page_combo.setCurrentIndex(dialog.page_combo.findData("last"))
        dialog.position_combo.setCurrentIndex(dialog.position_combo.findData("top_right"))
        appearance = dialog.get_appearance()
        assert appearance.page == "last"
        assert appearance.width_mm == 60.0
        assert appearance.height_mm == 25.0
        assert appearance.position_preference is PositionPreference.TOP_RIGHT
        assert dialog.get_selected_template() == "corporate"

    def test_unknown_template_falls_back_to_default_dimensions(self, qapp):
        default = SignatureAppearance(
            visible=True,
            width_mm=44,
            height_mm=22,
            position_preference=PositionPreference.AUTO,
        )
        dialog = self._make_dialog(default_appearance=default)
        dialog.template_combo.addItem("Unknown", "does_not_exist")
        dialog.template_combo.setCurrentIndex(dialog.template_combo.findData("does_not_exist"))
        appearance = dialog.get_appearance()
        assert appearance.width_mm == 44
        assert appearance.height_mm == 22

    def test_custom_position_selection_opens_preview_and_cancel_restores(
        self, qapp, monkeypatch, preview_dialog_cls
    ):
        default = SignatureAppearance(
            visible=True,
            template="default",
            width_mm=44,
            height_mm=22,
            position_preference=PositionPreference.BOTTOM_LEFT,
            show_date=False,
        )
        files = [Path("/files/first.pdf"), Path("/files/second.pdf")]
        dialog = self._make_dialog(default_appearance=default, preview_files=files)
        assert dialog.preview_files == files
        assert preview_dialog_cls == []

        dialog.position_combo.setCurrentIndex(dialog.position_combo.findData("custom"))

        assert len(preview_dialog_cls) == 1
        preview = preview_dialog_cls[0]
        assert preview.shown is True
        kwargs = preview.kwargs
        assert kwargs["parent"] is dialog
        assert kwargs["pdf_path"] == files[0]
        assert kwargs["page_spec"] == "last"
        assert kwargs["template_name"] == "default"
        assert kwargs["width_mm"] == 50
        assert kwargs["height_mm"] == 20
        assert kwargs["initial_position"] is None
        assert kwargs["file_count"] == 2
        assert kwargs["on_apply"] == dialog._on_preview_applied
        assert kwargs["on_cancel"] == dialog._on_preview_cancelled
        assert kwargs["password"] is None
        assert dialog.position_combo.currentData() == "custom"

        kwargs["on_cancel"]()
        assert dialog.position_combo.currentData() == "bottom_left"
        assert dialog.get_appearance().position_preference is PositionPreference.BOTTOM_LEFT
        assert dialog.position_summary_label.isHidden()

        dialog.position_combo.setCurrentIndex(dialog.position_combo.findData("custom"))
        assert len(preview_dialog_cls) == 2
        chosen = CustomPosition(0.2, 0.8)
        preview_dialog_cls[1].kwargs["on_apply"](chosen)

        assert dialog._custom_position == chosen
        assert dialog.position_combo.currentData() == "custom"
        assert not dialog.position_summary_label.isHidden()
        summary = dialog.position_summary_label.text()
        assert "Custom position:" in summary
        assert "20%" in summary
        assert "80%" in summary
        appearance = dialog.get_appearance()
        assert appearance.position_preference is PositionPreference.CUSTOM
        assert appearance.custom_position == chosen
        assert appearance.show_date is False
        assert appearance.width_mm == 50
        assert appearance.height_mm == 20

        dialog.preview_button.click()
        assert len(preview_dialog_cls) == 3
        reopened = preview_dialog_cls[2]
        assert reopened.kwargs["initial_position"] == chosen
        reopened.kwargs["on_cancel"]()
        assert dialog.position_combo.currentData() == "custom"
        assert dialog.position_summary_label.text() == summary

    def test_encrypted_preview_password_is_forwarded_to_position_dialog(
        self, qapp, tmp_path, preview_dialog_cls
    ):
        encrypted = _write_encrypted_pdf(tmp_path / "encrypted.pdf")
        dialog = self._make_dialog(
            default_appearance=SignatureAppearance(visible=True),
            preview_files=[encrypted],
            pdf_passwords={encrypted: "user-secret"},
        )
        dialog.position_combo.setCurrentIndex(dialog.position_combo.findData("custom"))
        assert len(preview_dialog_cls) == 1
        assert preview_dialog_cls[0].kwargs["password"] == "user-secret"  # noqa: S105

    def test_preview_button_uses_resolved_custom_page_spec(self, qapp, preview_dialog_cls):
        default = SignatureAppearance(
            visible=True,
            position_preference=PositionPreference.BOTTOM_LEFT,
        )
        dialog = self._make_dialog(
            default_appearance=default,
            preview_files=[Path("/files/doc.pdf")],
        )
        dialog.page_combo.setCurrentIndex(dialog.page_combo.findData("custom"))
        dialog.custom_page_entry.setText(" 2-3 ")

        dialog.preview_button.click()
        assert len(preview_dialog_cls) == 1
        assert preview_dialog_cls[0].kwargs["page_spec"] == "2-3"
        assert preview_dialog_cls[0].kwargs["file_count"] == 1
        preview_dialog_cls[0].kwargs["on_cancel"]()

        dialog.custom_page_entry.setText("   ")
        dialog.preview_button.click()
        assert len(preview_dialog_cls) == 2
        assert preview_dialog_cls[1].kwargs["page_spec"] == "last"
        preview_dialog_cls[1].kwargs["on_cancel"]()
        assert dialog.position_combo.currentData() == "bottom_left"

        dialog.preview_button.click()
        preview_dialog_cls[2].kwargs["on_apply"](CustomPosition(0.6, 0.4))
        assert dialog.position_combo.currentData() == "custom"
        assert dialog.get_appearance().custom_position == CustomPosition(0.6, 0.4)

    @pytest.mark.parametrize("preview_files", [None, [], [Path("")], [Path("   ")]])
    def test_missing_preview_files_restores_previous_position(
        self, qapp, preview_dialog_cls, preview_files
    ):
        default = SignatureAppearance(
            visible=True,
            position_preference=PositionPreference.BOTTOM_LEFT,
        )
        dialog = self._make_dialog(
            default_appearance=default,
            preview_files=preview_files,
        )
        dialog.position_combo.setCurrentIndex(dialog.position_combo.findData("custom"))
        assert preview_dialog_cls == []
        assert dialog.position_combo.currentData() == "bottom_left"

    def test_preview_construction_error_restores_previous_position(self, qapp, monkeypatch):
        class FailingPreviewDialog:
            def __init__(self, **kwargs):
                raise RuntimeError("cannot open preview")

        monkeypatch.setattr(dialog_mod, "PositionPreviewDialog", FailingPreviewDialog)
        default = SignatureAppearance(
            visible=True,
            position_preference=PositionPreference.TOP_RIGHT,
        )
        dialog = self._make_dialog(
            default_appearance=default,
            preview_files=[Path("/files/doc.pdf")],
        )
        dialog.position_combo.setCurrentIndex(dialog.position_combo.findData("custom"))
        assert dialog.position_combo.currentData() == "top_right"

    def test_constructor_does_not_open_preview_eagerly(self, qapp, monkeypatch):
        sentinel = MagicMock(side_effect=AssertionError("preview opened eagerly"))
        monkeypatch.setattr(dialog_mod, "PositionPreviewDialog", sentinel)
        dialog = self._make_dialog(preview_files=[Path("/test/doc.pdf")])
        sentinel.assert_not_called()
        assert dialog.preview_files == [Path("/test/doc.pdf")]

    def test_ask_returns_none_on_reject(self, qapp, monkeypatch):
        monkeypatch.setattr(
            SignatureOptionsDialog,
            "exec",
            lambda self: QDialog.DialogCode.Rejected,
        )
        assert SignatureOptionsDialog.ask(preview_files=[], settings=_settings()) is None

    def test_ask_returns_result_on_accept(self, qapp, monkeypatch):
        monkeypatch.setattr(
            SignatureOptionsDialog,
            "exec",
            lambda self: QDialog.DialogCode.Accepted,
        )
        result = SignatureOptionsDialog.ask(
            preview_files=[],
            default_appearance=SignatureAppearance(visible=True, template="default", page="first"),
            settings=_settings(default_signature_reason="  Approve  "),
        )
        assert result is not None
        assert isinstance(result, SignatureOptionsResult)
        assert result.template == "default"
        assert result.appearance.visible is True
        assert result.appearance.page == "first"
        assert result.metadata["reason"] == "Approve"

    def test_template_preview_renders_and_falls_back_to_text_only(self, qapp, monkeypatch):
        dialog = self._make_dialog()
        assert dialog.header.title_label.text() == "Signature options"
        assert dialog.template_preview_label.objectName() == "templatePreviewLabel"
        assert dialog.template_preview_label.text() == ""
        assert not dialog.template_preview_label.pixmap().isNull()
        assert "Visible stamp" in dialog.template_tip_label.text()

        dialog.template_combo.setCurrentIndex(dialog.template_combo.findData(""))
        assert dialog.template_preview_label.text() == "Text-only signature stamp"
        assert "invisibly" in dialog.template_tip_label.text()

        def broken_load(_name):
            raise RuntimeError("cannot load")

        monkeypatch.setattr(dialog_mod, "load_template", broken_load)
        dialog.template_combo.setCurrentIndex(dialog.template_combo.findData("corporate"))
        assert dialog.template_preview_label.text() == "Text-only signature stamp"


def _write_pdf(path: Path, pages: int = 2) -> Path:
    doc = fitz.open()
    for index in range(pages):
        page = doc.new_page(width=400.0, height=500.0)
        page.insert_text((40, 60), f"Page {index + 1}", fontsize=14)
    doc.save(path)
    doc.close()
    return path


def _write_encrypted_pdf(path: Path) -> Path:
    doc = fitz.open()
    doc.new_page(width=400.0, height=500.0)
    doc.save(
        path,
        encryption=fitz.PDF_ENCRYPT_AES_256,
        owner_pw="owner-secret",
        user_pw="user-secret",
    )
    doc.close()
    return path


def _pixmap_digest(pixmap) -> bytes:
    data = QByteArray()
    buffer = QBuffer(data)
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    pixmap.save(buffer, "PNG")
    buffer.close()
    return bytes(data)


def _wait_until(qapp, predicate, timeout: float = 5.0) -> None:
    deadline = time.monotonic() + timeout
    while not predicate():
        if time.monotonic() >= deadline:
            raise AssertionError("timed out waiting for condition")
        qapp.processEvents()
        time.sleep(0.005)
    qapp.processEvents()


class TestSignaturePreviewPanel:
    def test_placeholder_without_files(self, qapp):
        panel = SignaturePreviewPanel()
        try:
            assert panel.accessibleName() == "Signature preview"
            assert panel.state == "empty"
            assert panel.preview_stack.currentWidget() is panel.placeholder_label
            assert not panel.placeholder_label.isHidden()
            assert panel.preview_label.isHidden()
            assert panel.placeholder_label.text().strip()
            panel.refresh_now()
            assert panel.state == "empty"
        finally:
            panel.deleteLater()

    def test_debounces_and_refresh_now_renders_real_pdf(self, qapp, tmp_path):
        pdf = _write_pdf(tmp_path / "doc.pdf", pages=2)
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([pdf])
            assert panel._refresh_timer.isActive()
            assert panel._refresh_timer.interval() == 150
            appearance = SignatureAppearance(
                visible=True,
                page="last",
                width_mm=50,
                height_mm=20,
                position_preference=PositionPreference.BOTTOM_RIGHT,
            )
            panel.set_preview("default", "last", True, appearance=appearance)
            assert panel._refresh_timer.isActive()
            panel.refresh_now()

            assert not panel._refresh_timer.isActive()
            assert panel.state == "ready"
            assert panel.last_template == "default"
            assert panel.last_visible is True
            assert panel.page_index == 1
            assert panel.total_pages == 2
            assert panel.preview_stack.currentWidget() is panel.preview_label
            assert not panel.preview_label.isHidden()
            assert not panel.preview_label.pixmap().isNull()
            assert "Page 2 of 2" in panel.status_label.text()
            assert "visible stamp" in panel.status_label.text().lower()
        finally:
            panel.deleteLater()

    def test_updates_when_template_page_and_visibility_change(self, qapp, tmp_path):
        pdf = _write_pdf(tmp_path / "doc.pdf", pages=2)
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([pdf])
            appearance = SignatureAppearance(
                visible=True,
                page="last",
                width_mm=50,
                height_mm=20,
                position_preference=PositionPreference.BOTTOM_RIGHT,
            )
            panel.set_preview("default", "last", True, appearance=appearance)
            panel.refresh_now()
            visible_digest = _pixmap_digest(panel.preview_label.pixmap())

            panel.set_preview("corporate", "first", True, appearance=appearance)
            assert panel._refresh_timer.isActive()
            panel.refresh_now()
            assert panel.page_index == 0
            assert "Page 1 of 2" in panel.status_label.text()
            corporate_digest = _pixmap_digest(panel.preview_label.pixmap())
            assert corporate_digest != visible_digest

            invisible = SignatureAppearance(visible=False)
            panel.set_preview("", "first", False, appearance=invisible)
            panel.refresh_now()
            assert panel.state == "ready"
            assert panel.last_visible is False
            assert "metadata" in panel.status_label.text().lower()
            assert _pixmap_digest(panel.preview_label.pixmap()) != corporate_digest
        finally:
            panel.deleteLater()

    def test_custom_position_changes_rendered_overlay(self, qapp, tmp_path):
        pdf = _write_pdf(tmp_path / "doc.pdf", pages=1)
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([pdf])
            right = SignatureAppearance(
                visible=True,
                width_mm=50,
                height_mm=20,
                position_preference=PositionPreference.BOTTOM_RIGHT,
            )
            panel.set_preview("default", "last", True, appearance=right)
            panel.refresh_now()
            right_digest = _pixmap_digest(panel.preview_label.pixmap())

            custom = CustomPosition(0.25, 0.25)
            custom_appearance = SignatureAppearance(
                visible=True,
                width_mm=50,
                height_mm=20,
                position_preference=PositionPreference.CUSTOM,
                custom_position=custom,
            )
            panel.set_preview(
                "default",
                "last",
                True,
                appearance=custom_appearance,
                custom_position=custom,
            )
            panel.refresh_now()
            assert panel.state == "ready"
            assert _pixmap_digest(panel.preview_label.pixmap()) != right_digest
        finally:
            panel.deleteLater()

    def test_corrupt_pdf_shows_friendly_inline_message(self, qapp, tmp_path):
        corrupt = tmp_path / "corrupt.pdf"
        corrupt.write_bytes(b"this is not a valid pdf file")
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([corrupt])
            panel.set_preview(
                "default",
                "last",
                True,
                appearance=SignatureAppearance(visible=True),
            )
            panel.refresh_now()
            assert panel.state == "error"
            assert panel.preview_stack.currentWidget() is panel.placeholder_label
            assert "Preview unavailable" in panel.placeholder_label.text()
            assert "corrupt" in panel.status_label.text().lower()
            assert panel.status_label.objectName() == "errorText"
        finally:
            panel.deleteLater()

    def test_encrypted_pdf_shows_friendly_inline_message(self, qapp, tmp_path):
        encrypted = _write_encrypted_pdf(tmp_path / "encrypted.pdf")
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([encrypted])
            panel.set_preview("default", "last", True)
            panel.refresh_now()
            assert panel.state == "error"
            assert "encrypted" in panel.status_label.text().lower()
            assert "password" in panel.status_label.text().lower()
            assert "Preview unavailable" in panel.placeholder_label.text()
        finally:
            panel.deleteLater()

    def test_encrypted_pdf_with_password_renders_preview(self, qapp, tmp_path):
        encrypted = _write_encrypted_pdf(tmp_path / "encrypted.pdf")
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([encrypted], passwords={encrypted: "user-secret"})
            panel.set_preview("default", "last", True)
            panel.refresh_now()
            assert panel.state == "ready"
            assert panel.page_index == 0
            assert not panel.preview_label.pixmap().isNull()
            assert "Page 1 of 1" in panel.status_label.text()
        finally:
            panel.deleteLater()

    def test_encrypted_pdf_wrong_password_shows_incorrect_message(self, qapp, tmp_path):
        encrypted = _write_encrypted_pdf(tmp_path / "encrypted.pdf")
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([encrypted], passwords={encrypted: "wrong-password"})
            panel.set_preview("default", "last", True)
            panel.refresh_now()
            assert panel.state == "error"
            message = panel.status_label.text().lower()
            assert "incorrect" in message
            assert "password" in message
            assert "Encrypted PDF" not in panel.status_label.text()

            panel.set_pdf_passwords({encrypted: "user-secret"})
            panel.refresh_now()
            assert panel.state == "ready"
        finally:
            panel.deleteLater()

    def test_preview_password_copies_clear_on_files_change_close_and_destroy(self, qapp, tmp_path):
        plain = _write_pdf(tmp_path / "plain.pdf")
        encrypted = _write_encrypted_pdf(tmp_path / "encrypted.pdf")
        panel = SignaturePreviewPanel(pdf_passwords={encrypted: "user-secret"})
        try:
            assert panel.pdf_passwords == {encrypted.resolve(): "user-secret"}
            panel.set_files([plain], passwords={encrypted: "user-secret"})
            assert panel.pdf_passwords
            panel.set_files([plain])
            assert panel.pdf_passwords == {}
            panel.set_files([encrypted], passwords={encrypted: "user-secret"})
            assert panel.pdf_passwords
            panel.close()
            assert panel.pdf_passwords == {}
            panel.set_pdf_passwords({encrypted: "user-secret"})
            panel.deleteLater()
            QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
            qapp.processEvents()
            assert panel._pdf_passwords == {}
        finally:
            pass

    def test_unexpected_render_failure_does_not_crash(self, qapp, tmp_path, monkeypatch):
        pdf = _write_pdf(tmp_path / "doc.pdf", pages=1)
        monkeypatch.setattr(
            preview_panel_mod,
            "render_pdf_page",
            lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("boom")),
        )
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([pdf])
            panel.set_preview("default", "last", True)
            panel.refresh_now()
            assert panel.state == "error"
            assert panel.status_label.text().strip()
        finally:
            panel.deleteLater()

    def test_render_recovers_after_invalid_preview_is_replaced(self, qapp, tmp_path):
        pdf = _write_pdf(tmp_path / "doc.pdf", pages=1)
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([pdf])
            panel.set_preview("default", "last", True)
            panel.refresh_now()
            assert panel.state == "ready"
            panel.set_files([])
            assert panel.state == "empty"
            assert panel.preview_stack.currentWidget() is panel.placeholder_label
        finally:
            panel.deleteLater()

    def test_timer_refresh_renders_in_background_thread(self, qapp, tmp_path, monkeypatch):
        pdf = _write_pdf(tmp_path / "doc.pdf", pages=2)
        main_thread = threading.get_ident()
        determine_threads: list[int] = []
        render_threads: list[int] = []
        original_determine = preview_panel_mod.determine_preview_page
        original_render = preview_panel_mod.render_pdf_page

        def tracking_determine(*args, **kwargs):
            determine_threads.append(threading.get_ident())
            return original_determine(*args, **kwargs)

        def tracking_render(*args, **kwargs):
            render_threads.append(threading.get_ident())
            return original_render(*args, **kwargs)

        monkeypatch.setattr(preview_panel_mod, "determine_preview_page", tracking_determine)
        monkeypatch.setattr(preview_panel_mod, "render_pdf_page", tracking_render)
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([pdf])
            panel.set_preview(
                "default",
                "last",
                True,
                appearance=SignatureAppearance(
                    visible=True,
                    page="last",
                    width_mm=50,
                    height_mm=20,
                    position_preference=PositionPreference.BOTTOM_RIGHT,
                ),
            )
            _wait_until(
                qapp,
                lambda: panel.state == "ready" and panel.last_template == "default",
            )
            assert panel.page_index == 1
            assert panel.total_pages == 2
            assert not panel.preview_label.pixmap().isNull()
            assert "Page 2 of 2" in panel.status_label.text()
            assert render_threads and all(tid != main_thread for tid in render_threads)
            assert determine_threads and all(tid != main_thread for tid in determine_threads)
        finally:
            panel.deleteLater()
            qapp.processEvents()

    def test_stale_async_result_is_discarded(self, qapp, tmp_path, monkeypatch):
        pdf = _write_pdf(tmp_path / "doc.pdf", pages=2)
        first_started = threading.Event()
        first_finished = threading.Event()
        original_render = preview_panel_mod.render_pdf_page

        def delayed_render(path, page_index, **kwargs):
            result = original_render(path, page_index, **kwargs)
            if page_index == 1:
                first_started.set()
                time.sleep(0.25)
                first_finished.set()
            return result

        monkeypatch.setattr(preview_panel_mod, "render_pdf_page", delayed_render)
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([pdf])
            panel.set_preview(
                "default",
                "last",
                True,
                appearance=SignatureAppearance(
                    visible=True,
                    page="last",
                    width_mm=50,
                    height_mm=20,
                    position_preference=PositionPreference.BOTTOM_RIGHT,
                ),
            )
            panel._refresh_timer.stop()
            panel._refresh_timer.timeout.emit()
            _wait_until(qapp, first_started.is_set)
            assert panel.state == "loading"

            panel.set_preview(
                "corporate",
                "first",
                True,
                appearance=SignatureAppearance(
                    visible=True,
                    page="first",
                    width_mm=60,
                    height_mm=25,
                    position_preference=PositionPreference.TOP_LEFT,
                ),
            )
            panel._refresh_timer.stop()
            panel._refresh_timer.timeout.emit()
            _wait_until(
                qapp,
                lambda: panel.state == "ready" and panel.last_template == "corporate",
            )
            assert panel.page_index == 0

            _wait_until(qapp, first_finished.is_set)
            _wait_until(qapp, lambda: not panel._tasks)
            qapp.processEvents()
            assert panel.state == "ready"
            assert panel.last_template == "corporate"
            assert panel.last_visible is True
            assert panel.page_index == 0
            assert panel.total_pages == 2
            assert "Page 1 of 2" in panel.status_label.text()
        finally:
            panel.deleteLater()
            qapp.processEvents()

    def test_refresh_now_invalidates_inflight_async_render(self, qapp, tmp_path, monkeypatch):
        pdf = _write_pdf(tmp_path / "doc.pdf", pages=2)
        started = threading.Event()
        finished = threading.Event()
        original_render = preview_panel_mod.render_pdf_page

        def delayed_render(path, page_index, **kwargs):
            result = original_render(path, page_index, **kwargs)
            if page_index == 1:
                started.set()
                time.sleep(0.25)
                finished.set()
            return result

        monkeypatch.setattr(preview_panel_mod, "render_pdf_page", delayed_render)
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([pdf])
            panel.set_preview(
                "default",
                "last",
                True,
                appearance=SignatureAppearance(
                    visible=True,
                    page="last",
                    width_mm=50,
                    height_mm=20,
                    position_preference=PositionPreference.BOTTOM_RIGHT,
                ),
            )
            panel._refresh_timer.stop()
            panel._refresh_timer.timeout.emit()
            _wait_until(qapp, started.is_set)

            panel.set_preview(
                "corporate",
                "first",
                True,
                appearance=SignatureAppearance(
                    visible=True,
                    page="first",
                    width_mm=60,
                    height_mm=25,
                    position_preference=PositionPreference.TOP_LEFT,
                ),
            )
            panel.refresh_now()
            assert panel.state == "ready"
            assert panel.last_template == "corporate"
            assert panel.page_index == 0
            assert "Page 1 of 2" in panel.status_label.text()

            _wait_until(qapp, finished.is_set)
            _wait_until(qapp, lambda: not panel._tasks)
            qapp.processEvents()
            assert panel.state == "ready"
            assert panel.last_template == "corporate"
            assert panel.page_index == 0
            assert "Page 1 of 2" in panel.status_label.text()
        finally:
            panel.deleteLater()
            qapp.processEvents()

    def test_close_and_delete_during_async_render_are_safe(self, qapp, tmp_path, monkeypatch):
        pdf = _write_pdf(tmp_path / "doc.pdf", pages=1)
        started = threading.Event()
        release = threading.Event()
        finished = threading.Event()
        original_render = preview_panel_mod.render_pdf_page

        def blocking_render(*args, **kwargs):
            started.set()
            release.wait(2.0)
            try:
                return original_render(*args, **kwargs)
            finally:
                finished.set()

        monkeypatch.setattr(preview_panel_mod, "render_pdf_page", blocking_render)

        panel = SignaturePreviewPanel()
        try:
            panel.set_files([pdf])
            panel.set_preview("default", "last", True)
            panel._refresh_timer.stop()
            panel._refresh_timer.timeout.emit()
            _wait_until(qapp, started.is_set)
            panel.close()
            release.set()
            _wait_until(qapp, finished.is_set)
            qapp.processEvents()
            assert panel.state != "ready"
            assert panel.last_image is None
        finally:
            panel.deleteLater()
            qapp.processEvents()

        started.clear()
        release.clear()
        finished.clear()
        doomed = SignaturePreviewPanel()
        doomed.set_files([pdf])
        doomed.set_preview("default", "last", True)
        doomed._refresh_timer.stop()
        doomed._refresh_timer.timeout.emit()
        _wait_until(qapp, started.is_set)
        doomed.close()
        doomed.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        qapp.processEvents()
        release.set()
        _wait_until(qapp, finished.is_set)
        for _ in range(10):
            qapp.processEvents()
            time.sleep(0.005)

    @pytest.mark.parametrize("kind", ["corrupt", "encrypted"])
    def test_error_state_clears_stale_preview_metadata(self, qapp, tmp_path, kind):
        valid = _write_pdf(tmp_path / "valid.pdf", pages=2)
        bad = tmp_path / f"{kind}.pdf"
        if kind == "corrupt":
            bad.write_bytes(b"this is not a valid pdf file")
        else:
            _write_encrypted_pdf(bad)
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([valid])
            panel.set_preview(
                "default",
                "last",
                True,
                appearance=SignatureAppearance(
                    visible=True,
                    page="last",
                    width_mm=50,
                    height_mm=20,
                    position_preference=PositionPreference.BOTTOM_RIGHT,
                ),
            )
            panel.refresh_now()
            assert panel.state == "ready"
            assert panel.page_index == 1
            assert panel.total_pages == 2
            assert panel.last_template == "default"
            assert panel.last_visible is True
            assert panel.last_image is not None

            panel.set_files([bad])
            panel.set_preview("default", "last", True)
            panel.refresh_now()

            assert panel.state == "error"
            assert panel.page_index is None
            assert panel.total_pages == 0
            assert panel.last_template == ""
            assert panel.last_visible is False
            assert panel.last_image is None
            assert panel.preview_stack.currentWidget() is panel.placeholder_label
            assert "Preview unavailable" in panel.placeholder_label.text()
            assert kind in panel.status_label.text().lower()
            assert panel.status_label.objectName() == "errorText"
        finally:
            panel.deleteLater()
            qapp.processEvents()


class TestSignatureOptionsDialogPreviewIntegration:
    def _make_dialog(self, **kwargs) -> SignatureOptionsDialog:
        kwargs.setdefault("settings", _settings())
        return SignatureOptionsDialog(**kwargs)

    def test_dialog_previews_encrypted_pdf_with_cached_password(self, qapp, tmp_path):
        encrypted = _write_encrypted_pdf(tmp_path / "encrypted.pdf")
        dialog = self._make_dialog(
            preview_files=[encrypted],
            pdf_passwords={encrypted: "user-secret"},
        )
        try:
            dialog.preview_panel.refresh_now()
            assert dialog.preview_panel.state == "ready"
            assert dialog.preview_panel.page_index == 0
            assert dialog._password_for_path(encrypted) == "user-secret"
        finally:
            dialog.close()
            dialog.deleteLater()
            qapp.processEvents()

    def test_dialog_clears_password_copies_on_reject_and_close(self, qapp, tmp_path):
        encrypted = _write_encrypted_pdf(tmp_path / "encrypted.pdf")
        dialog = self._make_dialog(
            preview_files=[encrypted],
            pdf_passwords={encrypted: "user-secret"},
        )
        try:
            assert dialog.pdf_passwords == {encrypted.resolve(): "user-secret"}
            assert dialog.preview_panel.pdf_passwords
            dialog.reject()
            assert dialog._pdf_passwords == {}
            assert dialog.preview_panel.pdf_passwords == {}

            dialog._pdf_passwords[encrypted.resolve()] = "user-secret"
            dialog.preview_panel.set_pdf_passwords({encrypted: "user-secret"})
            dialog.close()
            assert dialog._pdf_passwords == {}
            assert dialog.preview_panel.pdf_passwords == {}
        finally:
            dialog.deleteLater()
            qapp.processEvents()

    def test_live_preview_panel_and_two_column_layout(self, qapp, tmp_path):
        pdf = _write_pdf(tmp_path / "doc.pdf", pages=2)
        dialog = self._make_dialog(preview_files=[pdf])
        try:
            assert isinstance(dialog.preview_panel, SignaturePreviewPanel)
            assert dialog.preview_panel.accessibleName() == "Signature preview"
            assert dialog.preview_panel.files == [pdf]
            assert dialog.width() == 880
            assert dialog.height() == 700
            assert dialog.placement_title.objectName() == "sectionTitle"
            assert dialog.preview_title.objectName() == "sectionTitle"

            dialog.preview_panel.refresh_now()
            assert dialog.preview_panel.state == "ready"
            assert dialog.preview_panel.page_index == 1
            assert "Page 2 of 2" in dialog.preview_panel.status_label.text()

            dialog.show()
            qapp.processEvents()
            left_x = dialog.template_combo.mapTo(dialog, QPoint(0, 0)).x()
            right_x = dialog.preview_panel.mapTo(dialog, QPoint(0, 0)).x()
            assert right_x > left_x
            assert dialog.preview_panel.isVisible()
        finally:
            dialog.close()
            dialog.deleteLater()

    def test_dialog_option_changes_update_preview_panel(self, qapp, tmp_path):
        pdf = _write_pdf(tmp_path / "doc.pdf", pages=2)
        dialog = self._make_dialog(preview_files=[pdf])
        try:
            dialog.preview_panel.refresh_now()
            initial_digest = _pixmap_digest(dialog.preview_panel.preview_label.pixmap())
            assert dialog.preview_panel.page_index == 1

            dialog.page_combo.setCurrentIndex(dialog.page_combo.findData("first"))
            assert dialog.preview_panel._refresh_timer.isActive()
            dialog.preview_panel.refresh_now()
            assert dialog.preview_panel.page_index == 0
            assert "Page 1 of 2" in dialog.preview_panel.status_label.text()

            dialog.page_combo.setCurrentIndex(dialog.page_combo.findData("custom"))
            dialog.custom_page_entry.setText("2")
            assert dialog.preview_panel._refresh_timer.isActive()
            dialog.preview_panel.refresh_now()
            assert dialog.preview_panel.page_index == 1

            dialog.template_combo.setCurrentIndex(dialog.template_combo.findData(""))
            dialog.preview_panel.refresh_now()
            assert dialog.preview_panel.last_visible is False
            assert dialog.preview_panel.last_template == ""
            invisible_digest = _pixmap_digest(dialog.preview_panel.preview_label.pixmap())
            assert invisible_digest != initial_digest

            dialog.template_combo.setCurrentIndex(dialog.template_combo.findData("corporate"))
            dialog.position_combo.setCurrentIndex(dialog.position_combo.findData("top_left"))
            dialog.preview_panel.refresh_now()
            assert dialog.preview_panel.last_visible is True
            assert dialog.preview_panel.last_template == "corporate"
            assert dialog.preview_panel.state == "ready"
        finally:
            dialog.deleteLater()

    def test_without_preview_files_keeps_placeholder_and_min_height(self, qapp):
        dialog = self._make_dialog(preview_files=None)
        try:
            assert dialog.height() >= 520
            assert dialog.minimumHeight() >= 520
            assert dialog.preview_panel.state == "empty"
            assert dialog.preview_panel.preview_stack.currentWidget() is (
                dialog.preview_panel.placeholder_label
            )
            assert dialog.preview_panel.placeholder_label.text().strip()
        finally:
            dialog.deleteLater()

    def test_buddies_icons_and_accessibility(self, qapp):
        dialog = self._make_dialog()
        try:
            assert dialog.template_label.buddy() is dialog.template_combo
            assert dialog.page_label.buddy() is dialog.page_combo
            assert dialog.custom_label.buddy() is dialog.custom_page_entry
            assert dialog.pos_label.buddy() is dialog.position_combo
            assert not dialog.preview_button.icon().isNull()
            assert not dialog.sign_button.icon().isNull()
            assert dialog.cancel_button.objectName() == "ghostButton"
            assert dialog.sign_button.objectName() == "primaryButton"
            assert dialog.preview_panel.accessibleName() == "Signature preview"
        finally:
            dialog.deleteLater()

    def test_dialog_and_panel_sources_have_no_inline_hex_colors(self):
        for module in (dialog_mod, preview_panel_mod):
            source = Path(module.__file__).read_text(encoding="utf-8")
            assert re.search(r"#[0-9A-Fa-f]{6}", source) is None, module.__name__


class TestSignatureFieldChoiceHelpers:
    def test_signature_options_result_field_name_defaults_to_none(self):
        result = SignatureOptionsResult(
            appearance=SignatureAppearance(),
            template="",
            metadata={},
        )
        assert result.field_name is None
        named = SignatureOptionsResult(
            appearance=SignatureAppearance(),
            template="",
            metadata={},
            field_name="Signature1",
        )
        assert named.field_name == "Signature1"

    def test_get_field_choices_labels_and_rejection_reason(self):
        fields = [
            SignatureFieldInfo(name="Sig1", page_index=0, rect=(10, 20, 30, 40)),
            SignatureFieldInfo(
                name="Filled",
                page_index=1,
                rect=(10, 20, 30, 40),
                is_signed=True,
                rejection_reason="Field is already signed",
            ),
        ]
        choices = get_field_choices(fields)
        assert choices[0] == ("", "New signature field (automatic)")
        assert choices[1] == ("Sig1", "Sig1")
        assert choices[2][0] == "Filled"
        assert "Field is already signed" in choices[2][1]

    def test_format_signature_field_info(self):
        info = SignatureFieldInfo(name="Sig1", page_index=1, rect=(72.0, 648.0, 272.0, 708.0))
        text = format_signature_field_info(info)
        assert "Field 'Sig1'" in text
        assert "page 2" in text
        assert "rect (72, 648, 272, 708)" in text
        unknown = SignatureFieldInfo(name="NoRect")
        assert "page ?" in format_signature_field_info(unknown)
        assert "rect (—)" in format_signature_field_info(unknown)

    def test_intersect_signature_fields_common_names_and_merged_reasons(self):
        first = [
            SignatureFieldInfo(name="Common", page_index=0, rect=(0, 0, 10, 10)),
            SignatureFieldInfo(name="OnlyFirst", page_index=0, rect=(0, 0, 10, 10)),
        ]
        second = [
            SignatureFieldInfo(
                name="Common",
                page_index=1,
                rect=(5, 5, 15, 15),
                rejection_reason="Field is read-only",
            ),
            SignatureFieldInfo(name="OnlySecond", page_index=1, rect=(0, 0, 10, 10)),
        ]
        merged = intersect_signature_fields([first, second], ["one.pdf", "two.pdf"])
        assert [field.name for field in merged] == ["Common"]
        assert "read-only" in (merged[0].rejection_reason or "")
        assert "two.pdf" in (merged[0].rejection_reason or "")
        assert merged[0].page_index == 0
        assert intersect_signature_fields([]) == []


class TestSignatureOptionsDialogFields:
    def _make_dialog(self, **kwargs) -> SignatureOptionsDialog:
        kwargs.setdefault("settings", _settings())
        return SignatureOptionsDialog(**kwargs)

    @pytest.fixture
    def fields_pdf(self, tmp_path):
        return create_pdf_with_fields(
            tmp_path / "fields.pdf",
            [
                {
                    "name": "Sig1",
                    "page": 0,
                    "rect": (72, 72, 272, 132),
                    "title": "Approval",
                },
                {
                    "name": "Locked",
                    "page": 1,
                    "rect": (100, 100, 300, 160),
                    "readonly": True,
                },
            ],
            pages=2,
        )

    def test_field_combo_populated_with_empty_and_disabled_fields(self, qapp, fields_pdf):
        dialog = self._make_dialog(preview_files=[fields_pdf])
        try:
            combo = dialog.field_combo
            assert combo.count() == 3
            assert combo.itemText(0) == "New signature field (automatic)"
            assert combo.itemData(0) == ""
            sig_index = combo.findData("Sig1")
            locked_index = combo.findData("Locked")
            assert sig_index > 0
            assert locked_index > 0
            assert combo.itemText(sig_index) == "Sig1"
            locked_item = combo.model().item(locked_index)
            assert locked_item.isEnabled() is False
            assert "read-only" in combo.itemText(locked_index)
            assert "read-only" in (combo.itemData(locked_index, 3) or "")
            assert dialog.get_selected_field_name() is None
            assert dialog.get_result().field_name is None
            assert dialog.field_info_label.isHidden()
            assert combo.accessibleName() == "Signature field"
        finally:
            dialog.deleteLater()

    def test_disabled_field_cannot_become_selected(self, qapp, fields_pdf):
        dialog = self._make_dialog(preview_files=[fields_pdf])
        try:
            locked_index = dialog.field_combo.findData("Locked")
            dialog.field_combo.setCurrentIndex(locked_index)
            assert dialog.field_combo.currentIndex() == 0
            assert dialog.get_selected_field_name() is None
        finally:
            dialog.deleteLater()

    def test_selecting_field_disables_placement_shows_info_and_jumps_preview(
        self, qapp, fields_pdf
    ):
        dialog = self._make_dialog(preview_files=[fields_pdf])
        try:
            dialog.preview_panel.refresh_now()
            assert dialog.preview_panel.page_index == 1
            initial_digest = _pixmap_digest(dialog.preview_panel.preview_label.pixmap())

            dialog.field_combo.setCurrentIndex(dialog.field_combo.findData("Sig1"))
            assert dialog.get_selected_field_name() == "Sig1"
            assert not dialog.field_info_label.isHidden()
            info_text = dialog.field_info_label.text()
            assert "Field 'Sig1'" in info_text
            assert "page 1" in info_text
            assert "rect (72, 72, 272, 132)" in info_text
            assert dialog.page_combo.isEnabled() is False
            assert dialog.page_label.isEnabled() is False
            assert dialog.position_combo.isEnabled() is False
            assert dialog.pos_label.isEnabled() is False
            assert dialog.preview_button.isEnabled() is False
            assert dialog.custom_page_entry.isEnabled() is False
            assert dialog.custom_page_entry.isHidden()
            assert dialog.template_combo.isEnabled() is True

            assert dialog.preview_panel.is_refresh_pending()
            dialog.preview_panel.refresh_now()
            assert dialog.preview_panel.page_index == 0
            assert dialog.preview_panel.last_field_name == "Sig1"
            assert dialog.preview_panel.last_field_rect == (72.0, 72.0, 272.0, 132.0)
            assert "field Sig1" in dialog.preview_panel.status_label.text()
            assert _pixmap_digest(dialog.preview_panel.preview_label.pixmap()) != initial_digest

            dialog.field_combo.setCurrentIndex(0)
            assert dialog.get_selected_field_name() is None
            assert dialog.field_info_label.isHidden()
            assert dialog.page_combo.isEnabled() is True
            assert dialog.position_combo.isEnabled() is True
            assert dialog.preview_button.isEnabled() is True
            dialog.preview_panel.refresh_now()
            assert dialog.preview_panel.last_field_name is None
            assert dialog.preview_panel.page_index == 1
        finally:
            dialog.deleteLater()

    def test_replace_field_appearance_checkbox_default_and_result(self, qapp, fields_pdf):
        dialog = self._make_dialog(preview_files=[fields_pdf])
        try:
            checkbox = dialog.replace_appearance_checkbox
            assert checkbox.text() == "Replace field appearance with stamp template"
            assert checkbox.isChecked() is False
            assert dialog.get_appearance().replace_field_appearance is False

            dialog.field_combo.setCurrentIndex(dialog.field_combo.findData("Sig1"))
            dialog.preview_panel.refresh_now()
            preserved_digest = _pixmap_digest(dialog.preview_panel.preview_label.pixmap())

            checkbox.setChecked(True)
            result = dialog.get_result()
            assert result.field_name == "Sig1"
            assert result.appearance.replace_field_appearance is True
            assert dialog.get_appearance().replace_field_appearance is True
            dialog.preview_panel.refresh_now()
            assert _pixmap_digest(dialog.preview_panel.preview_label.pixmap()) != preserved_digest

            checkbox.setChecked(False)
            assert dialog.get_result().appearance.replace_field_appearance is False
        finally:
            dialog.deleteLater()

    def test_field_discovery_receives_pdf_passwords(self, qapp, tmp_path, monkeypatch):
        encrypted = create_pdf_with_fields(
            tmp_path / "encrypted_fields.pdf",
            [{"name": "EncryptedSig", "page": 0}],
            user_password="user-secret",  # noqa: S106
            owner_password="owner-secret",  # noqa: S106
        )
        calls: list[tuple[Path, str | None]] = []
        original = dialog_mod.list_signature_fields

        def spy(path, password=None):
            calls.append((Path(path), password))
            return original(path, password=password)

        monkeypatch.setattr(dialog_mod, "list_signature_fields", spy)
        dialog = self._make_dialog(
            preview_files=[encrypted],
            pdf_passwords={encrypted: "user-secret"},
        )
        try:
            assert calls == [(encrypted, "user-secret")]
            assert dialog.field_combo.findData("EncryptedSig") > 0
            assert dialog.get_selected_field_name() is None
        finally:
            dialog.deleteLater()

    def test_batch_field_combo_uses_common_fields(self, qapp, tmp_path, monkeypatch):
        first = tmp_path / "one.pdf"
        second = tmp_path / "two.pdf"
        first.write_bytes(b"%PDF-1.4")
        second.write_bytes(b"%PDF-1.4")

        def fake_list(path, password=None):
            if Path(path).name == "one.pdf":
                return [
                    SignatureFieldInfo(name="Shared", page_index=0, rect=(0, 0, 10, 10)),
                    SignatureFieldInfo(name="OnlyOne", page_index=0, rect=(0, 0, 10, 10)),
                ]
            return [
                SignatureFieldInfo(
                    name="Shared",
                    page_index=1,
                    rect=(5, 5, 20, 20),
                    rejection_reason="Field is already signed",
                ),
                SignatureFieldInfo(name="OnlyTwo", page_index=1, rect=(0, 0, 10, 10)),
            ]

        monkeypatch.setattr(dialog_mod, "list_signature_fields", fake_list)
        dialog = self._make_dialog(preview_files=[first, second])
        try:
            assert dialog.field_combo.count() == 2
            assert dialog.field_combo.findData("Shared") == 1
            assert dialog.field_combo.findData("OnlyOne") == -1
            assert dialog.field_combo.findData("OnlyTwo") == -1
            assert "already signed" in dialog.field_combo.itemText(1)
            assert "two.pdf" in dialog.field_combo.itemText(1)
            assert dialog.field_combo.model().item(1).isEnabled() is False
        finally:
            dialog.deleteLater()

    def test_dialog_without_preview_files_has_only_new_field_choice(self, qapp):
        dialog = self._make_dialog()
        try:
            assert dialog.field_combo.count() == 1
            assert dialog.field_combo.itemText(0) == "New signature field (automatic)"
            assert dialog.get_result().field_name is None
            assert dialog.replace_appearance_checkbox.isChecked() is False
        finally:
            dialog.deleteLater()


class TestSignaturePreviewPanelFieldOverlay:
    def test_field_overlay_jumps_page_and_draws_rectangle(self, qapp, tmp_path):
        pdf = create_pdf_with_fields(
            tmp_path / "overlay.pdf",
            [{"name": "Sig1", "page": 0, "rect": (60, 100, 260, 160)}],
            pages=2,
        )
        field_info = next(info for info in list_signature_fields(pdf) if info.name == "Sig1")
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([pdf])
            appearance = SignatureAppearance(
                visible=True,
                page="last",
                position_preference=PositionPreference.BOTTOM_RIGHT,
            )
            panel.set_preview("default", "last", True, appearance=appearance)
            panel.refresh_now()
            assert panel.page_index == 1
            plain_digest = _pixmap_digest(panel.preview_label.pixmap())

            panel.set_preview(
                "default",
                "last",
                True,
                appearance=appearance,
                field_info=field_info,
            )
            assert panel.field_name == "Sig1"
            assert panel.field_rect == (60.0, 100.0, 260.0, 160.0)
            assert panel.field_page == 0
            panel.refresh_now()
            assert panel.page_index == 0
            assert panel.last_field_name == "Sig1"
            assert panel.last_field_rect == (60.0, 100.0, 260.0, 160.0)
            assert "field Sig1" in panel.status_label.text()
            preserved_digest = _pixmap_digest(panel.preview_label.pixmap())
            assert preserved_digest != plain_digest

            replaced = SignatureAppearance(
                visible=True,
                page="last",
                position_preference=PositionPreference.BOTTOM_RIGHT,
                replace_field_appearance=True,
            )
            panel.set_preview(
                "corporate",
                "last",
                True,
                appearance=replaced,
                field_info=field_info,
            )
            panel.refresh_now()
            replaced_digest = _pixmap_digest(panel.preview_label.pixmap())
            assert replaced_digest != preserved_digest

            panel.set_preview("default", "last", True, appearance=appearance, field_info=None)
            panel.refresh_now()
            assert panel.last_field_name is None
            assert panel.last_field_rect is None
            assert panel.page_index == 1
        finally:
            panel.deleteLater()

    def test_set_field_overlay_persists_across_preview_update(self, qapp, tmp_path):
        pdf = create_pdf_with_fields(
            tmp_path / "overlay2.pdf",
            [{"name": "Sig1", "page": 1, "rect": (20, 40, 120, 90)}],
            pages=2,
        )
        field_info = next(info for info in list_signature_fields(pdf) if info.name == "Sig1")
        panel = SignaturePreviewPanel()
        try:
            panel.set_files([pdf])
            panel.set_field_overlay(field_info)
            panel.set_preview("default", "first", True)
            panel.refresh_now()
            assert panel.page_index == 1
            assert panel.last_field_name == "Sig1"
            assert panel.last_field_rect == (20.0, 40.0, 120.0, 90.0)

            panel.set_field_overlay(None)
            panel.set_preview("default", "last", True)
            panel.refresh_now()
            assert panel.field_name is None
            assert panel.last_field_name is None
            assert panel.page_index == 1
        finally:
            panel.deleteLater()


class TestSignatureOptionsAppearanceDefaults:
    def _settings(self, tmp_path, **overrides):
        values = {
            "default_visible": True,
            "default_page": "last",
            "signature_width_mm": 50,
            "signature_height_mm": 20,
            "signature_image_path": None,
            "qr_enabled": False,
            "qr_position": "left",
            "signature_template": "",
            "default_signature_reason": "",
            "default_signature_location": "",
            "default_signature_contact": "",
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    def test_defaults_initialize_visible_text_stamp_from_resolver(self, qapp, tmp_path):
        image = tmp_path / "seal.png"
        image.write_bytes(b"png")
        settings = self._settings(
            tmp_path,
            default_visible=True,
            default_page="first",
            signature_width_mm=44,
            signature_height_mm=22,
            signature_image_path=image,
            qr_enabled=True,
            qr_position="right",
        )
        dialog = SignatureOptionsDialog(settings=settings)
        try:
            assert dialog.template_combo.currentData() == TEXT_STAMP_VALUE
            assert dialog.get_selected_template() == ""
            assert dialog.page_combo.currentData() == "first"

            appearance = dialog.get_appearance()
            assert appearance.visible is True
            assert appearance.template == ""
            assert appearance.page == "first"
            assert appearance.width_mm == 44
            assert appearance.height_mm == 22
            assert appearance.image_path == image
            assert appearance.qr_enabled is True
            assert appearance.qr_position == "right"

            result = dialog.get_result()
            assert result.template == ""
            assert result.visible is True
            assert result.page == "first"
            assert "Visible stamp" in dialog.template_tip_label.text()
        finally:
            dialog.deleteLater()

    def test_configured_template_wins_dimensions_image_and_qr(self, qapp, tmp_path):
        image = tmp_path / "raw.png"
        image.write_bytes(b"png")
        settings = self._settings(
            tmp_path,
            default_visible=True,
            signature_template="corporate",
            signature_width_mm=90,
            signature_height_mm=40,
            signature_image_path=image,
            qr_enabled=False,
        )
        dialog = SignatureOptionsDialog(settings=settings)
        try:
            assert dialog.template_combo.currentData() == "corporate"
            appearance = dialog.get_appearance()
            assert appearance.visible is True
            assert appearance.template == "corporate"
            assert appearance.width_mm == 60
            assert appearance.height_mm == 25
            assert appearance.image_path is None
            assert appearance.qr_enabled is False

            dialog.template_combo.setCurrentIndex(dialog.template_combo.findData(TEXT_STAMP_VALUE))
            text_appearance = dialog.get_appearance()
            assert text_appearance.visible is True
            assert text_appearance.template == ""
            assert text_appearance.width_mm == 90
            assert text_appearance.height_mm == 40
            assert text_appearance.image_path == image
            assert text_appearance.qr_enabled is False
        finally:
            dialog.deleteLater()

    def test_template_qr_does_not_leak_to_text_stamp_after_switching(self, qapp, tmp_path):
        settings = self._settings(
            tmp_path,
            default_visible=True,
            signature_template="with_qr",
            qr_enabled=False,
        )
        dialog = SignatureOptionsDialog(settings=settings)
        try:
            assert dialog.template_combo.currentData() == "with_qr"
            assert dialog.get_appearance().qr_enabled is True

            dialog.template_combo.setCurrentIndex(dialog.template_combo.findData(TEXT_STAMP_VALUE))
            appearance = dialog.get_appearance()
            assert appearance.visible is True
            assert appearance.template == ""
            assert appearance.qr_enabled is False
            assert dialog.get_selected_template() == ""
        finally:
            dialog.deleteLater()

    def test_default_visible_false_starts_invisible_until_template_selected(self, qapp, tmp_path):
        settings = self._settings(
            tmp_path,
            default_visible=False,
            signature_template="corporate",
        )
        dialog = SignatureOptionsDialog(settings=settings)
        try:
            assert dialog.template_combo.currentData() == ""
            appearance = dialog.get_appearance()
            assert appearance.visible is False
            assert appearance.template == ""
            assert dialog.page_label.isHidden() is True

            dialog.template_combo.setCurrentIndex(dialog.template_combo.findData("corporate"))
            selected = dialog.get_appearance()
            assert selected.visible is True
            assert selected.template == "corporate"
            assert selected.width_mm == 60
            result = dialog.get_result()
            assert result.visible is True
            assert result.template == "corporate"
            assert result.page == "last"
        finally:
            dialog.deleteLater()

    def test_explicit_caller_appearance_is_preserved(self, qapp, tmp_path):
        image = tmp_path / "custom.png"
        image.write_bytes(b"png")
        settings = self._settings(
            tmp_path,
            default_visible=False,
            signature_template="corporate",
            signature_width_mm=90,
            signature_height_mm=40,
        )
        default = SignatureAppearance(
            visible=True,
            page="1,3",
            width_mm=33,
            height_mm=17,
            position_preference=PositionPreference.TOP_RIGHT,
            image_path=image,
            show_date=False,
            qr_enabled=True,
            qr_position="right",
        )
        dialog = SignatureOptionsDialog(settings=settings, default_appearance=default)
        try:
            assert dialog.template_combo.currentData() == TEXT_STAMP_VALUE
            assert dialog.page_combo.currentData() == "custom"
            assert dialog.custom_page_entry.text() == "1,3"
            assert dialog.position_combo.currentData() == "top_right"

            appearance = dialog.get_appearance()
            assert appearance.visible is True
            assert appearance.template == ""
            assert appearance.page == "1,3"
            assert appearance.width_mm == 33
            assert appearance.height_mm == 17
            assert appearance.image_path == image
            assert appearance.show_date is False
            assert appearance.qr_enabled is True
            assert appearance.qr_position == "right"
            assert appearance.position_preference is PositionPreference.TOP_RIGHT
        finally:
            dialog.deleteLater()

    def test_result_exposes_visible_and_page_defaults(self):
        appearance = SignatureAppearance(visible=True, page="first")
        result = SignatureOptionsResult(appearance=appearance, template="")

        assert result.visible is True
        assert result.page == "first"

        explicit = SignatureOptionsResult(
            appearance=SignatureAppearance(visible=False),
            template="corporate",
            visible=True,
            page="all",
        )
        assert explicit.visible is True
        assert explicit.page == "all"


def test_preview_dialog_receives_qr_preview_options(qapp, preview_dialog_cls):
    default = SignatureAppearance(
        visible=True,
        template="minimal",
        qr_enabled=True,
        qr_position="right",
    )
    dialog = SignatureOptionsDialog(
        settings=_settings(
            default_visible=True,
            signature_template="minimal",
            qr_enabled=True,
            qr_position="right",
        ),
        default_appearance=default,
        preview_files=[Path("/files/doc.pdf")],
    )
    try:
        dialog.position_combo.setCurrentIndex(dialog.position_combo.findData("custom"))
        assert len(preview_dialog_cls) == 1
        assert preview_dialog_cls[0].kwargs["qr_enabled"] is True
        assert preview_dialog_cls[0].kwargs["qr_position"] == "right"
    finally:
        dialog.close()
        dialog.deleteLater()
