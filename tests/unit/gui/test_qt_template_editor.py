"""Tests for the PySide6 signature template editor dialog."""

from __future__ import annotations

from pathlib import Path

import pytest
from PySide6.QtWidgets import QDialog

from pdfsigner.core.signature import Layer, Template
from pdfsigner.gui.dialogs import template_editor_dialog as ted
from pdfsigner.gui.dialogs.template_editor_dialog import (
    FieldData,
    TemplateEditorDialog,
    predefined_fields,
)

pytestmark = pytest.mark.gui


def _sample_template() -> Template:
    return Template(
        name="custom_card",
        description="Existing custom template",
        width_mm=80,
        height_mm=30,
        layers=[
            Layer(type="background", color="#fafafa"),
            Layer(type="border", color="#112233", border_width=1),
            Layer(type="qr", x=72, y=10, width=25, height=80),
            Layer(
                type="text",
                x=5,
                y=30,
                text="{signer_name}",
                font_size=11,
                color="#000000",
            ),
            Layer(type="text", x=5, y=65, text="Approved", font_size=9, color="#445566"),
        ],
    )


class TestTemplateEditorData:
    def test_field_data_defaults(self):
        data = FieldData(text="{signer_name}")
        assert data.text == "{signer_name}"
        assert data.font_size == 10
        assert data.color == "#333333"
        assert data.is_variable is False

    def test_predefined_fields_include_core_variables(self):
        fields = predefined_fields()
        assert isinstance(fields, list)
        placeholders = {placeholder for _label, placeholder in fields}
        assert {"{signer_name}", "{org}", "{date}"}.issubset(placeholders)
        assert ("Signer name", "{signer_name}") in fields


class TestTemplateEditorCreate:
    def test_defaults_and_initial_preview(self, qapp):
        dialog = TemplateEditorDialog()
        try:
            assert dialog.isModal()
            assert dialog.width() == 580
            assert dialog.height() == 720
            assert dialog.name_edit.text() == "my_template"
            assert dialog.width_spin.value() == 60
            assert dialog.height_spin.value() == 25
            assert dialog.width_spin.minimum() == 10
            assert dialog.width_spin.maximum() == 200
            assert dialog.height_spin.minimum() == 5
            assert dialog.height_spin.maximum() == 100
            assert dialog.border_check.isChecked() is True
            assert dialog.qr_check.isChecked() is False
            assert dialog.qr_position_combo.isEnabled() is False

            assert len(dialog.fields) == 2
            first, second = (row.get_field_data() for row in dialog.fields)
            assert first.text == "{signer_name}"
            assert first.font_size == 11
            assert first.color == "#000000"
            assert first.is_variable is True
            assert second.text == "{date}"
            assert second.font_size == 8
            assert second.is_variable is True
            assert dialog._preview_ok is True
            assert not dialog.preview_label.pixmap().isNull()
        finally:
            dialog.deleteLater()

    def test_build_template_with_all_elements(self, qapp):
        dialog = TemplateEditorDialog()
        try:
            dialog.name_edit.setText("id_card")
            dialog.description_edit.setText("Badge with QR")
            dialog.width_spin.setValue(85)
            dialog.height_spin.setValue(32)
            dialog.bg_color_edit.setText("#F0F0F0")
            dialog.border_check.setChecked(True)
            dialog.border_color_edit.setText("#112233")
            dialog.add_field(FieldData("Approved", font_size=12, color="#FF0000"))
            dialog.qr_check.setChecked(True)
            assert dialog.qr_position_combo.isEnabled() is True
            dialog.qr_position_combo.setCurrentIndex(dialog.qr_position_combo.findData("right"))

            template = dialog.build_template()
            assert template.validate() == []
            assert template.name == "id_card"
            assert template.description == "Badge with QR"
            assert template.width_mm == 85
            assert template.height_mm == 32

            layers = template.layers
            assert layers[0].type == "background"
            assert layers[0].color == "#f0f0f0"
            assert layers[1].type == "border"
            assert layers[1].color == "#112233"
            assert layers[2].type == "qr"
            assert (layers[2].x, layers[2].y, layers[2].width, layers[2].height) == (
                72,
                10,
                25,
                80,
            )
            text_layers = [layer for layer in layers if layer.type == "text"]
            assert len(text_layers) == 3
            assert all(layer.x == 5 for layer in text_layers)
            assert [layer.text for layer in text_layers] == [
                "{signer_name}",
                "{date}",
                "Approved",
            ]
            assert [layer.y for layer in text_layers] == sorted(layer.y for layer in text_layers)
            assert text_layers[2].font_size == 12
            assert text_layers[2].color == "#ff0000"
            assert dialog._build_template().name == "id_card"
        finally:
            dialog.deleteLater()

    def test_qr_left_uses_offset_text_x_and_bumps_width(self, qapp):
        dialog = TemplateEditorDialog()
        try:
            assert dialog.width_spin.value() == 60
            dialog.qr_check.setChecked(True)
            # Width is bumped to at least 70 so QR and text fit.
            assert dialog.width_spin.value() >= 70
            dialog.qr_position_combo.setCurrentIndex(dialog.qr_position_combo.findData("left"))
            template = dialog.build_template()
            qr = next(layer for layer in template.layers if layer.type == "qr")
            assert qr.x == 3
            text = next(layer for layer in template.layers if layer.type == "text")
            assert text.x == 32
            dialog.qr_check.setChecked(False)
            assert dialog.qr_position_combo.isEnabled() is False
            assert not any(layer.type == "qr" for layer in dialog.build_template().layers)
        finally:
            dialog.deleteLater()

    def test_remove_all_fields_still_previews_and_saves(self, qapp, monkeypatch):
        captured: list[Template] = []

        def fake_save(template: Template) -> Path:
            captured.append(template)
            return Path("fake.json")

        monkeypatch.setattr(ted, "save_user_template", fake_save)
        dialog = TemplateEditorDialog()
        try:
            dialog.name_edit.setText("minimal_only")
            for row in list(dialog.fields):
                dialog.remove_field(row)
            template = dialog.build_template()
            assert template.validate() == []
            assert [layer.type for layer in template.layers] == ["background", "border"]
            dialog._update_preview()
            assert dialog._preview_ok is True
            assert dialog.save() is True
            assert captured and captured[0].name == "minimal_only"
        finally:
            dialog.deleteLater()

    def test_invalid_color_shows_error_in_preview_and_save(self, qapp, monkeypatch):
        calls: list[Template] = []
        monkeypatch.setattr(ted, "save_user_template", lambda template: calls.append(template))
        dialog = TemplateEditorDialog()
        try:
            dialog.name_edit.setText("valid_name")
            dialog.bg_color_edit.setText("not-a-color")
            dialog._update_preview()
            assert dialog._preview_ok is False
            assert "Invalid color" in dialog.preview_label.text()
            assert dialog.save() is False
            assert calls == []
            assert "Invalid color" in dialog.error_label.text()
        finally:
            dialog.deleteLater()


class TestTemplateEditorSave:
    def test_save_captures_template_invokes_callback_and_accepts(self, qapp, monkeypatch):
        captured: list[Template] = []
        callbacks: list[str] = []

        def fake_save(template: Template) -> Path:
            captured.append(template)
            return Path("custom_card.json")

        monkeypatch.setattr(ted, "save_user_template", fake_save)
        dialog = TemplateEditorDialog(on_template_saved=callbacks.append)
        try:
            dialog.name_edit.setText("custom_card")
            dialog.save_button.click()

            assert len(captured) == 1
            assert captured[0].name == "custom_card"
            assert callbacks == ["custom_card"]
            assert dialog.saved_template_name == "custom_card"
            assert dialog.result() == QDialog.DialogCode.Accepted
            assert dialog.error_label.text() == ""
        finally:
            dialog.deleteLater()

    def test_invalid_name_shows_inline_error_and_does_not_save(self, qapp, monkeypatch):
        calls: list[Template] = []
        monkeypatch.setattr(ted, "save_user_template", lambda template: calls.append(template))
        dialog = TemplateEditorDialog()
        try:
            dialog.name_edit.setText("bad name!")
            assert dialog.save() is False
            assert calls == []
            assert dialog.result() != QDialog.DialogCode.Accepted
            assert "Name must contain only" in dialog.error_label.text()

            dialog.name_edit.setText("")
            assert dialog.save() is False
            assert calls == []
            assert dialog.error_label.text() != ""
        finally:
            dialog.deleteLater()

    def test_save_exception_shows_inline_error(self, qapp, monkeypatch):
        def fail_save(_template: Template) -> Path:
            raise OSError("disk full")

        monkeypatch.setattr(ted, "save_user_template", fail_save)
        dialog = TemplateEditorDialog()
        try:
            dialog.name_edit.setText("valid_name")
            assert dialog.save() is False
            assert "Failed to save template" in dialog.error_label.text()
            assert dialog.result() != QDialog.DialogCode.Accepted
        finally:
            dialog.deleteLater()

    def test_cancel_rejects_without_saving(self, qapp, monkeypatch):
        calls: list[Template] = []
        monkeypatch.setattr(ted, "save_user_template", lambda template: calls.append(template))
        dialog = TemplateEditorDialog()
        try:
            dialog.show()
            dialog.cancel_button.click()
            assert calls == []
            assert dialog.result() == QDialog.DialogCode.Rejected
        finally:
            dialog.deleteLater()


class TestTemplateEditorEdit:
    def test_edit_mode_loads_values_and_disables_name(self, qapp, monkeypatch):
        template = _sample_template()
        captured: list[Template] = []
        monkeypatch.setattr(ted, "save_user_template", lambda value: captured.append(value))
        dialog = TemplateEditorDialog(edit_template=template)
        try:
            assert dialog.windowTitle() == "Edit Template"
            assert dialog.name_edit.text() == "custom_card"
            assert dialog.name_edit.isEnabled() is False
            assert dialog.description_edit.text() == "Existing custom template"
            assert dialog.width_spin.value() == 80
            assert dialog.height_spin.value() == 30
            assert dialog.bg_color_edit.text() == "#fafafa"
            assert dialog.border_check.isChecked() is True
            assert dialog.border_color_edit.text() == "#112233"
            assert dialog.qr_check.isChecked() is True
            assert dialog.qr_position_combo.isEnabled() is True
            assert dialog.qr_position_combo.currentData() == "right"

            data = [row.get_field_data() for row in dialog.fields]
            assert [(item.text, item.font_size, item.color) for item in data] == [
                ("{signer_name}", 11, "#000000"),
                ("Approved", 9, "#445566"),
            ]
            assert data[0].is_variable is True
            assert data[1].is_variable is False

            rebuilt = dialog.build_template()
            assert rebuilt.name == "custom_card"
            assert rebuilt.validate() == []
            assert dialog.save() is True
            assert captured and captured[0].name == "custom_card"
        finally:
            dialog.deleteLater()

    def test_edit_template_without_border_or_qr(self, qapp):
        template = Template(
            name="plain",
            description="",
            width_mm=60,
            height_mm=25,
            layers=[
                Layer(type="background", color="#ffffff"),
                Layer(type="text", x=5, y=30, text="Hello", font_size=10, color="#000000"),
            ],
        )
        dialog = TemplateEditorDialog(edit_template=template)
        try:
            assert dialog.border_check.isChecked() is False
            assert dialog.qr_check.isChecked() is False
            assert dialog.qr_position_combo.isEnabled() is False
            assert len(dialog.fields) == 1
            assert dialog.fields[0].get_field_data().text == "Hello"
            assert dialog.fields[0].get_field_data().is_variable is False
        finally:
            dialog.deleteLater()


class TestTemplateEditorLayoutUX:
    def test_preview_pinned_above_scroll_with_accessible_header(self, qapp):
        dialog = TemplateEditorDialog()
        try:
            dialog.show()
            for _ in range(3):
                qapp.processEvents()
            root = dialog.layout()
            assert root.itemAt(0).widget() is dialog.header
            assert root.itemAt(1).widget() is dialog.preview_group
            assert root.itemAt(2).widget() is dialog.form_scroll
            assert root.itemAt(3).widget() is dialog.footer
            assert dialog.preview_group.objectName() == "previewGroup"
            assert dialog.footer.objectName() == "dialogFooter"
            assert not dialog.form_scroll.isAncestorOf(dialog.preview_group)
            assert dialog.form_scroll.isAncestorOf(dialog.name_edit)
            assert dialog.header.title_label.objectName() == "dialogTitle"
            assert dialog.header.subtitle_label.objectName() == "caption"
            assert dialog.header.accessibleName() == "Create Custom Template"
            assert dialog.preview_label.accessibleName()
            assert dialog.cancel_button.nextInFocusChain() is dialog.save_button

            scroll_bar = dialog.form_scroll.verticalScrollBar()
            scroll_bar.setValue(scroll_bar.maximum())
            for _ in range(3):
                qapp.processEvents()
            assert dialog.preview_label.isVisible()
            assert not dialog.preview_label.pixmap().isNull()
        finally:
            dialog.deleteLater()

    def test_field_rows_two_line_layout_fits_default_width(self, qapp):
        dialog = TemplateEditorDialog()
        try:
            dialog.show()
            for _ in range(4):
                qapp.processEvents()
            assert len(dialog.fields) == 2
            row = dialog.fields[0]
            assert row.objectName() == "templateFieldRow"
            assert row.accessibleName()
            for widget in (
                row.up_button,
                row.down_button,
                row.text_edit,
                row.predefined_combo,
                row.font_size_spin,
                row.color_edit,
                row.color_button,
                row.delete_button,
            ):
                assert widget.accessibleName()
                geometry = widget.geometry()
                assert geometry.left() >= 0
                assert geometry.right() < row.width()
            assert row.predefined_combo.width() >= 150
            assert row.predefined_combo.geometry().top() > row.text_edit.geometry().bottom()
            assert row.color_edit.geometry().right() < row.color_button.geometry().left()
        finally:
            dialog.deleteLater()


class TestTemplateEditorFields:
    def test_add_move_and_remove_fields(self, qapp):
        dialog = TemplateEditorDialog()
        try:
            assert len(dialog.fields) == 2
            dialog.add_field()
            third = dialog.fields[-1]
            assert third.text == ""
            assert third.font_size == 10
            assert third.color == "#333333"

            added = dialog.add_field(FieldData("Approved", font_size=12, color="#00ff00"))
            assert len(dialog.fields) == 4
            assert dialog.fields[0].up_button.isEnabled() is False
            assert dialog.fields[-1].down_button.isEnabled() is False
            assert added.up_button.isEnabled() is True

            # Move "Approved" up one slot using the row button.
            index_before = dialog.fields.index(added)
            added.up_button.click()
            assert dialog.fields.index(added) == index_before - 1

            dialog.move_field_up(added)
            assert dialog.fields.index(added) == index_before - 2

            dialog.move_field_down(added)
            assert dialog.fields.index(added) == index_before - 1

            added.delete_button.click()
            assert added not in dialog.fields
            assert len(dialog.fields) == 3
            assert dialog.fields[0].up_button.isEnabled() is False
            assert dialog.fields[-1].down_button.isEnabled() is False
        finally:
            dialog.deleteLater()

    def test_predefined_combo_inserts_variable(self, qapp):
        dialog = TemplateEditorDialog()
        try:
            row = dialog.add_field(FieldData("", font_size=10, color="#333333"))
            index = row.predefined_combo.findData("{org}")
            assert index > 0
            row.predefined_combo.setCurrentIndex(index)
            row.predefined_combo.activated.emit(index)
            assert row.text_edit.text() == "{org}"
            assert row.get_field_data().is_variable is True

            row.color_edit.setText("#abcdef")
            row.font_size_spin.setValue(14)
            built = dialog.build_template()
            text_layer = next(
                layer for layer in built.layers if layer.type == "text" and layer.text == "{org}"
            )
            assert text_layer.color == "#abcdef"
            assert text_layer.font_size == 14
        finally:
            dialog.deleteLater()

    def test_preview_recovers_after_invalid_field_color(self, qapp):
        dialog = TemplateEditorDialog()
        try:
            row = dialog.fields[0]
            row.color_edit.setText("bogus")
            dialog._update_preview()
            assert dialog._preview_ok is False
            row.color_edit.setText("#123456")
            dialog._update_preview()
            assert dialog._preview_ok is True
            assert not dialog.preview_label.pixmap().isNull()
        finally:
            dialog.deleteLater()


class TestTemplateEditorIcons:
    def test_tool_buttons_use_themed_icons_not_glyphs(self, qapp):
        dialog = TemplateEditorDialog()
        try:
            row = dialog.fields[0]
            expected = (
                (row.up_button, "Move field up"),
                (row.down_button, "Move field down"),
                (row.delete_button, "Remove field"),
                (row.color_button, "Choose text color"),
                (dialog.bg_color_button, "Choose Background"),
                (dialog.border_color_button, "Choose Border Color"),
            )
            for button, accessible_name in expected:
                assert button.objectName() == "iconButton"
                assert button.text() == ""
                assert not button.icon().isNull()
                assert button.toolTip()
                assert button.accessibleName() == accessible_name

            assert not dialog.add_field_button.icon().isNull()
            assert dialog.add_field_button.text() == "Add field"
            assert not dialog.save_button.icon().isNull()
            assert dialog.save_button.objectName() == "primaryButton"
            assert not dialog.cancel_button.icon().isNull()
            assert dialog.cancel_button.objectName() == "ghostButton"
        finally:
            dialog.deleteLater()

    def test_template_dialog_source_has_no_glyph_buttons(self):
        source = Path(ted.__file__).read_text(encoding="utf-8")
        for glyph in ("\u25b2", "\u25bc", "\u2715", "\u2026"):
            assert glyph not in source
