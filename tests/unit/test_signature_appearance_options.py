"""Tests for shared signature appearance/template options resolution."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer.appearance_defaults import (
    SUPPORTED_POSITIONS,
    TEXT_STAMP_VALUE,
    appearance_from_settings,
    build_signature_appearance,
    coerce_named_preference,
    validate_template_name,
)
from pdfsigner.core.signer.pdf_signer import SignatureAppearance


def _settings(**overrides):
    values = {
        "default_visible": False,
        "default_page": "last",
        "signature_width_mm": 50,
        "signature_height_mm": 20,
        "signature_image_path": None,
        "qr_enabled": False,
        "qr_position": "left",
        "signature_template": "",
        "signature_position": "auto",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


class TestSharedBuildSignatureAppearance:
    def test_gui_module_reexports_shared_builder(self):
        from pdfsigner.core.signer import appearance_defaults
        from pdfsigner.gui import signature_options

        assert signature_options.build_signature_appearance is (
            appearance_defaults.build_signature_appearance
        )
        assert signature_options.coerce_named_preference is (
            appearance_defaults.coerce_named_preference
        )

    def test_template_owns_layout_dimensions_image_and_qr(self, tmp_path: Path):
        default = SignatureAppearance(
            visible=True,
            image_path=tmp_path / "raw.png",
            qr_enabled=False,
            show_date=False,
            qr_position="right",
        )

        appearance = build_signature_appearance(
            default,
            "with_qr",
            "all",
            "top_left",
            None,
            70.0,
            25.0,
        )

        assert appearance.visible is True
        assert appearance.template == "with_qr"
        assert appearance.page == "all"
        assert appearance.width_mm == 70
        assert appearance.height_mm == 25
        assert appearance.image_path is None
        assert appearance.qr_enabled is True
        assert appearance.show_date is False
        assert appearance.position_preference is PositionPreference.TOP_LEFT
        assert appearance.qr_position == "right"

    def test_plain_template_keeps_raw_qr_enabled_and_clears_image(self, tmp_path: Path):
        default = SignatureAppearance(
            visible=True,
            image_path=tmp_path / "raw.png",
            qr_enabled=True,
        )

        appearance = build_signature_appearance(
            default,
            "corporate",
            "first",
            "bottom_left",
            None,
            60.0,
            25.0,
        )

        assert appearance.template == "corporate"
        assert appearance.image_path is None
        assert appearance.qr_enabled is True
        assert appearance.position_preference is PositionPreference.BOTTOM_LEFT

    def test_text_stamp_uses_explicit_raw_dimensions_image_and_qr(self, tmp_path: Path):
        image = tmp_path / "seal.png"
        image.write_bytes(b"png")
        default = SignatureAppearance(
            visible=True,
            image_path=image,
            qr_enabled=True,
            width_mm=44,
            height_mm=22,
        )

        appearance = build_signature_appearance(
            default,
            TEXT_STAMP_VALUE,
            "first",
            "top_left",
            None,
            70.0,
            30.0,
            visible=True,
        )

        assert appearance.visible is True
        assert appearance.template == ""
        assert appearance.page == "first"
        assert appearance.width_mm == 70.0
        assert appearance.height_mm == 30.0
        assert appearance.image_path == image
        assert appearance.qr_enabled is True

    def test_invisible_option_resets_template_and_position(self, tmp_path: Path):
        seal = tmp_path / "seal.png"
        default = SignatureAppearance(
            visible=True,
            page="first",
            width_mm=44,
            height_mm=22,
            image_path=seal,
        )

        appearance = build_signature_appearance(
            default,
            "corporate",
            "all",
            "custom",
            CustomPosition(0.2, 0.8),
            70.0,
            30.0,
            visible=False,
        )

        assert appearance.visible is False
        assert appearance.template == ""
        assert appearance.page == "last"
        assert appearance.custom_position is None
        assert appearance.position_preference is not PositionPreference.CUSTOM
        assert appearance.width_mm == 44
        assert appearance.height_mm == 22
        assert appearance.image_path == seal

    def test_custom_position_requires_value(self):
        default = SignatureAppearance(visible=True)

        with pytest.raises(ValueError, match="CUSTOM"):
            build_signature_appearance(default, "corporate", "last", "custom", None, 60.0, 25.0)

        custom = CustomPosition(0.25, 0.75)
        appearance = build_signature_appearance(
            default, "corporate", "last", "custom", custom, 60.0, 25.0
        )
        assert appearance.position_preference is PositionPreference.CUSTOM
        assert appearance.custom_position == custom


class TestTemplateValidation:
    def test_builtin_template_validates(self):
        assert validate_template_name("corporate") == "corporate"
        assert validate_template_name("  default  ") == "default"

    @pytest.mark.parametrize("value", [None, "", "   ", TEXT_STAMP_VALUE])
    def test_empty_and_text_stamp_pseudo_are_valid_no_template(self, value):
        assert validate_template_name(value) == ""

    def test_unknown_template_raises(self):
        with pytest.raises(ValueError, match="not found"):
            validate_template_name("does_not_exist_template_xyz")

    def test_path_traversal_template_raises_value_error(self):
        with pytest.raises(ValueError):
            validate_template_name("../../etc/passwd")


class TestAppearanceSettingsOverrides:
    def test_cli_api_style_template_and_position_overrides_win_over_settings(self):
        appearance = appearance_from_settings(
            _settings(
                default_visible=True,
                signature_template="corporate",
                signature_position="bottom_right",
            ),
            template="minimal",
            position="top_left",
            page="all",
            qr_enabled=True,
        )

        assert appearance.template == "minimal"
        assert appearance.position_preference is PositionPreference.TOP_LEFT
        assert appearance.page == "all"
        assert appearance.qr_enabled is True
        # Minimal template owns its dimensions (60x12)
        assert appearance.width_mm == 60
        assert appearance.height_mm == 12

    def test_empty_template_override_disables_configured_template(self, tmp_path: Path):
        image = tmp_path / "raw.png"
        image.write_bytes(b"png")
        appearance = appearance_from_settings(
            _settings(
                default_visible=True,
                signature_template="corporate",
                signature_width_mm=52,
                signature_height_mm=23,
                signature_image_path=image,
                qr_enabled=True,
            ),
            template="",
            position="bottom_left",
        )

        assert appearance.template == ""
        assert appearance.width_mm == 52
        assert appearance.height_mm == 23
        assert appearance.image_path == image
        assert appearance.qr_enabled is True
        assert appearance.position_preference is PositionPreference.BOTTOM_LEFT

    def test_supported_positions_match_enum_named_values(self):
        expected = {
            "auto",
            "bottom_right",
            "bottom_left",
            "bottom_center",
            "top_right",
            "top_left",
        }
        assert set(SUPPORTED_POSITIONS) == expected
        for value in SUPPORTED_POSITIONS:
            assert coerce_named_preference(value) is PositionPreference(value)
        assert coerce_named_preference("custom") is PositionPreference.AUTO
        assert coerce_named_preference("invalid") is PositionPreference.AUTO
