"""Tests for signature options dialog custom-position integration."""

# GTK mocks must be installed before any gi import.
# isort: skip_file
from __future__ import annotations

import inspect
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

import tests.unit.conftest_gui  # noqa: F401  # Install GTK mocks before GUI imports

from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer.pdf_signer import SignatureAppearance


def _real_instance(cls, *args, **kwargs):
    """Instantiate a widget-backed class with mocked GTK methods."""
    instance = object.__new__(cls)
    cls.__init__(instance, *args, **kwargs)
    return instance


class FakeCombo:
    """Minimal ComboBoxText stand-in with deterministic active id state."""

    def __init__(self, active_id: str = ""):
        self.active_id = active_id
        self.visible = True
        self.set_calls: list[str] = []

    def get_active_id(self):
        return self.active_id

    def set_active_id(self, value):
        self.active_id = value
        self.set_calls.append(value)
        return True

    def set_visible(self, visible: bool) -> None:
        self.visible = bool(visible)

    def set_hexpand(self, value: bool) -> None:
        pass

    def append(self, *args) -> None:
        pass

    def connect(self, *args) -> None:
        pass


class FakeEntry:
    """Minimal Entry stand-in with deterministic text state."""

    def __init__(self, text: str = ""):
        self.text = text
        self.visible = True

    def get_text(self) -> str:
        return self.text

    def set_text(self, text: str) -> None:
        self.text = text

    def set_visible(self, visible: bool) -> None:
        self.visible = bool(visible)

    def grab_focus(self) -> None:
        pass


def _make_settings(template: str = "default") -> SimpleNamespace:
    return SimpleNamespace(
        signature_template=template,
        default_signature_reason="",
        default_signature_location="",
        default_signature_contact="",
    )


def _make_dialog(
    monkeypatch,
    *,
    settings_template: str = "default",
    active_template: str | None = None,
    active_position: str | None = None,
    default_appearance: SignatureAppearance | None = None,
    preview_files: list[Path] | None = None,
    page_id: str = "last",
    custom_pages: str = "",
):
    from pdfsigner.ui.dialogs import options_dialog as mod

    monkeypatch.setattr(mod, "get_settings", lambda: _make_settings(settings_template))
    dialog = _real_instance(
        mod.SignatureOptionsDialog,
        parent=MagicMock(),
        total_pages=3,
        default_appearance=default_appearance,
        preview_files=preview_files,
    )
    if active_template is None:
        active_template = settings_template
    dialog.template_combo = FakeCombo(active_template)
    dialog.page_combo = FakeCombo(page_id)
    dialog.custom_page_entry = FakeEntry(custom_pages)
    if active_position is None:
        if default_appearance is not None:
            active_position = default_appearance.position_preference.value
        else:
            active_position = PositionPreference.AUTO.value
    dialog.position_combo = FakeCombo(active_position)
    dialog._update_position_options_visibility()
    return dialog


@pytest.fixture
def preview_dialog_cls(monkeypatch):
    """Patch PositionPreviewDialog with a recording fake class."""
    from pdfsigner.ui.dialogs import options_dialog as mod

    instances: list[SimpleNamespace] = []

    class FakePreviewDialog:
        def __init__(self, **kwargs):
            self.kwargs = kwargs
            self.presented = False
            instances.append(self)

        def present(self) -> None:
            self.presented = True

    monkeypatch.setattr(mod, "PositionPreviewDialog", FakePreviewDialog)
    return instances


class TestResolveTemplateDimensions:
    def test_resolve_template_dimensions_uses_template_size_and_fallback(self, monkeypatch):
        from pdfsigner.ui.dialogs import options_dialog as mod

        seen: list[str] = []

        def fake_load(name: str):
            seen.append(name)
            if name == "custom_size":
                return SimpleNamespace(width_mm=70, height_mm=25)
            if name == "broken":
                raise RuntimeError("cannot load")
            return None

        monkeypatch.setattr(mod, "load_template", fake_load)

        assert mod.resolve_template_dimensions("custom_size", 50, 20) == (70.0, 25.0)
        assert mod.resolve_template_dimensions("", 50, 20) == (50.0, 20.0)
        assert mod.resolve_template_dimensions("missing", 44, 22) == (44.0, 22.0)
        assert mod.resolve_template_dimensions("broken", 44, 22) == (44.0, 22.0)
        assert seen == ["custom_size", "missing", "broken"]


class TestBuildSignatureAppearance:
    def _default(self) -> SignatureAppearance:
        return SignatureAppearance(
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

    def test_get_appearance_preserves_fields_and_custom_position(self):
        from pdfsigner.ui.dialogs.options_dialog import build_signature_appearance

        default = self._default()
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
        assert result.image_path == Path("/files/seal.png")
        assert result.show_date is False
        assert result.show_name is False
        assert result.qr_enabled is True
        assert result.qr_position == "right"
        # Original appearance is not mutated.
        assert default.position_preference is PositionPreference.BOTTOM_LEFT
        assert default.custom_position is None
        assert default.width_mm == 44

        named = build_signature_appearance(
            default, "corporate", "3", "top_right", position, 60.0, 25.0
        )
        assert named.position_preference is PositionPreference.TOP_RIGHT
        assert named.custom_position is None
        assert named.page == "3"
        assert named.show_date is False
        assert named.qr_enabled is True

        invisible = build_signature_appearance(default, "", "last", "custom", position, 70.0, 30.0)
        assert invisible.visible is False
        assert invisible.page == "last"
        assert invisible.custom_position is None
        assert invisible.position_preference is not PositionPreference.CUSTOM
        assert invisible.width_mm == 44
        assert invisible.height_mm == 22
        assert invisible.image_path == Path("/files/seal.png")
        assert invisible.show_date is False
        assert invisible.qr_enabled is True

        with pytest.raises(ValueError):
            build_signature_appearance(default, "corporate", "last", "custom", None, 60.0, 25.0)

    def test_get_appearance_delegates_uses_template_dimensions(self, monkeypatch):
        default = SignatureAppearance(
            visible=True,
            width_mm=44,
            height_mm=22,
            position_preference=PositionPreference.BOTTOM_LEFT,
            show_date=False,
            qr_position="right",
        )
        dialog = _make_dialog(
            monkeypatch,
            default_appearance=default,
            active_position="top_left",
            page_id="first",
        )

        appearance = dialog.get_appearance()
        assert appearance.visible is True
        assert appearance.page == "first"
        assert appearance.width_mm == 50
        assert appearance.height_mm == 20
        assert appearance.position_preference is PositionPreference.TOP_LEFT
        assert appearance.custom_position is None
        assert appearance.show_date is False
        assert appearance.qr_position == "right"

        dialog.page_combo = FakeCombo("custom")
        dialog.custom_page_entry = FakeEntry(" 2-4 ")
        dialog.position_combo = FakeCombo("custom")
        dialog._custom_position = CustomPosition(0.4, 0.6)
        appearance = dialog.get_appearance()
        assert appearance.page == "2-4"
        assert appearance.position_preference is PositionPreference.CUSTOM
        assert appearance.custom_position == CustomPosition(0.4, 0.6)

        dialog.custom_page_entry = FakeEntry("   ")
        assert dialog.get_appearance().page == "last"

    def test_get_appearance_falls_back_to_default_dimensions_for_unknown_template(
        self, monkeypatch
    ):
        default = SignatureAppearance(
            visible=True,
            width_mm=44,
            height_mm=22,
            position_preference=PositionPreference.AUTO,
        )
        dialog = _make_dialog(
            monkeypatch,
            active_template="does_not_exist",
            default_appearance=default,
        )
        appearance = dialog.get_appearance()
        assert appearance.width_mm == 44
        assert appearance.height_mm == 22


class TestPositionPreviewIntegration:
    def test_options_dialog_custom_selection_opens_preview_and_cancel_restores(
        self, monkeypatch, preview_dialog_cls
    ):
        default = SignatureAppearance(
            visible=True,
            width_mm=44,
            height_mm=22,
            position_preference=PositionPreference.BOTTOM_LEFT,
            show_date=False,
        )
        files = [Path("/files/first.pdf"), Path("/files/second.pdf")]
        dialog = _make_dialog(
            monkeypatch,
            default_appearance=default,
            preview_files=files,
        )
        assert dialog.preview_files == files
        assert dialog._custom_position is None

        dialog.position_combo.set_active_id("custom")
        dialog._on_position_changed(dialog.position_combo)

        assert len(preview_dialog_cls) == 1
        preview = preview_dialog_cls[0]
        assert preview.presented is True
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
        assert dialog.position_combo.get_active_id() == "custom"

        # Cancel restores the previous named position.
        kwargs["on_cancel"]()
        assert dialog.position_combo.get_active_id() == "bottom_left"
        assert dialog.get_appearance().position_preference is PositionPreference.BOTTOM_LEFT

        # Selecting custom again and applying stores the custom position.
        dialog.position_combo.set_active_id("custom")
        dialog._on_position_changed(dialog.position_combo)
        assert len(preview_dialog_cls) == 2
        chosen = CustomPosition(0.2, 0.8)
        preview_dialog_cls[1].kwargs["on_apply"](chosen)

        assert dialog._custom_position == chosen
        assert dialog.position_combo.get_active_id() == "custom"
        appearance = dialog.get_appearance()
        assert appearance.position_preference is PositionPreference.CUSTOM
        assert appearance.custom_position == chosen
        assert appearance.show_date is False
        assert appearance.width_mm == 50
        assert appearance.height_mm == 20

        # The Preview button reopens with the stored position as initial.
        dialog._on_preview_clicked(None)
        assert len(preview_dialog_cls) == 3
        reopened = preview_dialog_cls[2]
        assert reopened.kwargs["initial_position"] == chosen
        reopened.kwargs["on_cancel"]()
        assert dialog.position_combo.get_active_id() == "custom"

    def test_preview_button_uses_resolved_custom_page_spec(self, monkeypatch, preview_dialog_cls):
        default = SignatureAppearance(
            visible=True,
            position_preference=PositionPreference.BOTTOM_LEFT,
        )
        dialog = _make_dialog(
            monkeypatch,
            default_appearance=default,
            preview_files=[Path("/files/doc.pdf")],
        )
        dialog.page_combo = FakeCombo("custom")
        dialog.custom_page_entry = FakeEntry(" 2-3 ")

        dialog._on_preview_clicked(None)
        assert len(preview_dialog_cls) == 1
        assert preview_dialog_cls[0].kwargs["page_spec"] == "2-3"
        assert preview_dialog_cls[0].kwargs["file_count"] == 1
        preview_dialog_cls[0].kwargs["on_cancel"]()

        dialog.custom_page_entry = FakeEntry("   ")
        dialog._on_preview_clicked(None)
        assert len(preview_dialog_cls) == 2
        assert preview_dialog_cls[1].kwargs["page_spec"] == "last"
        preview_dialog_cls[1].kwargs["on_cancel"]()
        assert dialog.position_combo.get_active_id() == "bottom_left"

        # Applying from the Preview button switches position to custom.
        dialog._on_preview_clicked(None)
        preview_dialog_cls[2].kwargs["on_apply"](CustomPosition(0.6, 0.4))
        assert dialog.position_combo.get_active_id() == "custom"
        assert dialog.get_appearance().custom_position == CustomPosition(0.6, 0.4)

    @pytest.mark.parametrize("preview_files", [None, [], [Path("")], [Path("   ")]])
    def test_missing_preview_files_or_path_restores_previous_position(
        self, monkeypatch, preview_dialog_cls, preview_files
    ):
        default = SignatureAppearance(
            visible=True,
            position_preference=PositionPreference.BOTTOM_LEFT,
        )
        dialog = _make_dialog(
            monkeypatch,
            default_appearance=default,
            preview_files=preview_files,
        )
        dialog.position_combo.set_active_id("custom")
        dialog._on_position_changed(dialog.position_combo)

        assert preview_dialog_cls == []
        assert dialog.position_combo.get_active_id() == "bottom_left"

    def test_preview_construction_error_restores_previous_position(self, monkeypatch):
        from pdfsigner.ui.dialogs import options_dialog as mod

        class FailingPreviewDialog:
            def __init__(self, **kwargs):
                raise RuntimeError("cannot open preview")

        monkeypatch.setattr(mod, "PositionPreviewDialog", FailingPreviewDialog)
        default = SignatureAppearance(
            visible=True,
            position_preference=PositionPreference.TOP_RIGHT,
        )
        dialog = _make_dialog(
            monkeypatch,
            default_appearance=default,
            preview_files=[Path("/files/doc.pdf")],
        )
        dialog.position_combo.set_active_id("custom")
        dialog._on_position_changed(dialog.position_combo)
        assert dialog.position_combo.get_active_id() == "top_right"

    def test_options_dialog_constructor_does_not_open_preview_files(self, monkeypatch):
        from pdfsigner.ui.dialogs import options_dialog as mod

        sentinel = MagicMock(side_effect=AssertionError("preview opened eagerly"))
        monkeypatch.setattr(mod, "PositionPreviewDialog", sentinel)

        dialog = _make_dialog(
            monkeypatch,
            preview_files=[Path("/test/doc.pdf")],
        )

        sentinel.assert_not_called()
        assert dialog.preview_files == [Path("/test/doc.pdf")]


class TestInvisibleTemplate:
    def test_options_dialog_invisible_template_clears_custom(self, monkeypatch, preview_dialog_cls):
        default = SignatureAppearance(
            visible=True,
            width_mm=44,
            height_mm=22,
            position_preference=PositionPreference.CUSTOM,
            custom_position=CustomPosition(0.3, 0.7),
            show_date=False,
            image_path=Path("/files/seal.png"),
        )
        dialog = _make_dialog(
            monkeypatch,
            default_appearance=default,
            preview_files=[Path("/files/a.pdf")],
            active_position="custom",
        )
        assert dialog._custom_position == CustomPosition(0.3, 0.7)

        dialog._on_preview_clicked(None)
        assert preview_dialog_cls[0].kwargs["initial_position"] == CustomPosition(0.3, 0.7)
        preview_dialog_cls[0].kwargs["on_cancel"]()
        assert dialog.position_combo.get_active_id() == "custom"

        dialog.template_combo.set_active_id("")
        dialog._on_template_changed(dialog.template_combo)

        assert dialog._custom_position is None
        assert dialog.position_combo.get_active_id() != "custom"
        assert dialog.preview_button.set_visible.call_args_list[-1].args == (False,)
        assert dialog.page_label.set_visible.call_args_list[-1].args == (False,)
        assert dialog.position_combo.visible is False

        appearance = dialog.get_appearance()
        assert appearance.visible is False
        assert appearance.page == "last"
        assert appearance.custom_position is None
        assert appearance.position_preference is not PositionPreference.CUSTOM
        assert appearance.width_mm == 44
        assert appearance.height_mm == 22
        assert appearance.show_date is False
        assert appearance.image_path == Path("/files/seal.png")


class TestSourceIntegration:
    def test_extract_strings_includes_ui_directory(self):
        from pdfsigner.i18n.extract_strings import get_project_root, get_source_dirs

        expected = get_project_root() / "src" / "pdfsigner" / "ui"
        assert expected in get_source_dirs()

    def test_help_dialog_mentions_custom_preview(self):
        from pdfsigner.gui.help_dialog import HelpDialog

        options_source = inspect.getsource(HelpDialog._create_options_section)
        howto_source = inspect.getsource(HelpDialog._create_howto_section)
        assert "Custom" in options_source
        assert "preview" in options_source.lower()
        assert "preview" in howto_source.lower()
