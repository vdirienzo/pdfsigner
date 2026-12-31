"""Tests for template-based stamp image building and style creation."""

from unittest.mock import patch

from PIL import Image

from pdfsigner.core.signature.template_loader import load_template
from pdfsigner.core.signature.template_renderer import _mm_to_px
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.signer.stamp_builder import (
    build_stamp_style,
    render_template_stamp,
    render_template_stamp_image,
)


class TestRenderTemplateStampImage:
    """Tests for render_template_stamp_image."""

    def test_render_template_stamp_image_renders_builtin_template(self):
        """Builtin template renders to an RGB PIL image with template dimensions."""
        template = load_template("minimal")
        assert template is not None
        appearance = SignatureAppearance(visible=True)

        image = render_template_stamp_image(
            "minimal",
            "Test Signer",
            None,
            appearance,
        )

        assert isinstance(image, Image.Image)
        assert image.mode == "RGB"
        assert image.size == (
            _mm_to_px(template.width_mm),
            _mm_to_px(template.height_mm),
        )

    def test_render_template_stamp_path_wrapper_compatible(self):
        """render_template_stamp still returns a readable temporary PNG path."""
        appearance = SignatureAppearance(visible=True)

        stamp_path = render_template_stamp(
            "minimal",
            "Test Signer",
            None,
            appearance,
        )

        assert stamp_path is not None
        try:
            assert stamp_path.exists()
            assert stamp_path.suffix == ".png"
            with Image.open(stamp_path) as img:
                assert img.mode == "RGB"
        finally:
            stamp_path.unlink()


class TestBuildStampStyleWithTemplate:
    """Tests for build_stamp_style template branch."""

    def test_build_stamp_style_template_uses_pil_image(self):
        """Template stamp is wrapped directly as a PIL PdfImage without temp files."""
        from pyhanko.pdf_utils import images

        image = Image.new("RGB", (120, 40), color=(200, 10, 10))
        appearance = SignatureAppearance(visible=True)

        with (
            patch(
                "pdfsigner.core.signer.stamp_builder.render_template_stamp_image",
                return_value=image,
            ) as mock_render_image,
            patch(
                "pdfsigner.core.signer.stamp_builder.render_template_stamp",
                side_effect=AssertionError("path wrapper must not be used"),
            ),
            patch(
                "tempfile.NamedTemporaryFile",
                side_effect=AssertionError("template branch must not create temp files"),
            ),
        ):
            style = build_stamp_style(appearance, template_override="default")
            invisible_style = build_stamp_style(
                SignatureAppearance(visible=False),
                template_override="default",
            )

        assert style is not None
        assert isinstance(style.background, images.PdfImage)
        assert style.background.image is image
        assert invisible_style is None
        mock_render_image.assert_called_once()

    def test_template_preview_fallback_when_template_missing(self):
        """Missing template returns None and style falls back to text without raising."""
        appearance = SignatureAppearance(visible=True)

        with patch(
            "pdfsigner.core.signer.stamp_builder.render_template_stamp_image",
            return_value=None,
        ) as mock_render_image:
            style = build_stamp_style(appearance, template_override="missing-template")

        assert style is not None
        assert style.background is None
        assert "Signed by:" in style.stamp_text
        mock_render_image.assert_called_once()

        assert (
            render_template_stamp_image(
                "nonexistent_template_xyz",
                "Test Signer",
                None,
                appearance,
            )
            is None
        )
