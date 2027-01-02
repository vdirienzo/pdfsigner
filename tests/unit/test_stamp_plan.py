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


class TestTemplateQRCodeOverlay:
    """QR overlay behavior for template stamps."""

    @staticmethod
    def _payload() -> str:
        from pdfsigner.core.stamp.qr_payload import encode_qr_payload

        return encode_qr_payload(
            field_name="Signature1",
            cert_der=b"test-cert",
            prefix=b"%PDF-1.4\n%%EOF\n",
        )

    def _doc(self, tmp_path):
        from pathlib import Path

        path = Path(tmp_path) / "source.pdf"
        path.write_bytes(b"%PDF-1.4\n%%EOF\n")
        return path

    def test_template_without_qr_gets_enabled_qr_overlay_at_selected_side(self, tmp_path):
        from PIL import ImageChops

        pdf = self._doc(tmp_path)
        base = render_template_stamp_image(
            "minimal",
            "Test Signer",
            None,
            SignatureAppearance(visible=True, qr_enabled=False),
        )
        payload = self._payload()
        left = render_template_stamp_image(
            "minimal",
            "Test Signer",
            pdf,
            SignatureAppearance(visible=True, qr_enabled=True, qr_position="left"),
            qr_payload=payload,
        )
        right = render_template_stamp_image(
            "minimal",
            "Test Signer",
            pdf,
            SignatureAppearance(visible=True, qr_enabled=True, qr_position="right"),
            qr_payload=payload,
        )

        assert base is not None and left is not None and right is not None
        width = base.width
        left_bbox = ImageChops.difference(base.convert("RGB"), left.convert("RGB")).getbbox()
        right_bbox = ImageChops.difference(base.convert("RGB"), right.convert("RGB")).getbbox()
        assert left_bbox is not None and right_bbox is not None
        assert left_bbox[2] <= width // 2
        assert right_bbox[0] >= width // 2
        assert left_bbox != right_bbox

    def test_template_with_qr_layer_is_not_overlaid_twice(self, tmp_path, monkeypatch):
        from PIL import Image

        from pdfsigner.core.stamp import qr_generator

        pdf = self._doc(tmp_path)
        calls: list[object] = []

        def fake_qr(qr_data, size_px=240, border=1):
            calls.append(qr_data)
            return Image.new("RGB", (size_px, size_px), "black")

        monkeypatch.setattr(qr_generator, "generate_qr_image", fake_qr)
        payload = self._payload()

        image = render_template_stamp_image(
            "with_qr",
            "Test Signer",
            pdf,
            SignatureAppearance(visible=True, qr_enabled=True, qr_position="right"),
            qr_payload=payload,
        )

        assert image is not None
        assert calls == [payload]

    def test_path_wrapper_applies_qr_overlay_to_template_without_qr(self, tmp_path):
        from PIL import Image, ImageChops

        pdf = self._doc(tmp_path)
        plain = render_template_stamp(
            "minimal",
            "Test Signer",
            None,
            SignatureAppearance(visible=True, qr_enabled=False),
        )
        with_qr = render_template_stamp(
            "minimal",
            "Test Signer",
            pdf,
            SignatureAppearance(visible=True, qr_enabled=True, qr_position="right"),
            qr_payload=self._payload(),
        )
        assert plain is not None and with_qr is not None
        try:
            with Image.open(plain) as plain_img, Image.open(with_qr) as qr_img:
                bbox = ImageChops.difference(
                    plain_img.convert("RGB"), qr_img.convert("RGB")
                ).getbbox()
                assert bbox is not None
                assert bbox[0] >= plain_img.width // 2
        finally:
            plain.unlink()
            with_qr.unlink()

    def test_raw_qr_style_cleans_composer_temp_file_without_rotation(self, tmp_path, monkeypatch):
        from pdfsigner.core.signer.stamp_builder import build_stamp_style
        from pdfsigner.core.stamp import stamp_composer

        pdf = self._doc(tmp_path)
        temp_stamp = tmp_path / "qr_stamp.png"
        Image.new("RGB", (80, 40), color="white").save(temp_stamp)
        monkeypatch.setattr(
            stamp_composer,
            "compose_stamp_with_qr",
            lambda **kwargs: temp_stamp,
        )
        appearance = SignatureAppearance(
            visible=True,
            template="",
            qr_enabled=True,
        )

        style = build_stamp_style(
            appearance,
            input_path=pdf,
            signer_name="Test Signer",
            template_override="",
            page_rotation=0,
            qr_payload=self._payload(),
        )

        assert style is not None
        assert style.background is not None
        assert not temp_stamp.exists()

    def test_raw_qr_style_cleans_composer_temp_file_when_loading_fails(self, tmp_path, monkeypatch):
        from pdfsigner.core.signer.stamp_builder import build_stamp_style
        from pdfsigner.core.stamp import stamp_composer

        pdf = self._doc(tmp_path)
        bad_stamp = tmp_path / "bad_qr_stamp.png"
        bad_stamp.write_text("not an image")
        monkeypatch.setattr(
            stamp_composer,
            "compose_stamp_with_qr",
            lambda **kwargs: bad_stamp,
        )
        appearance = SignatureAppearance(
            visible=True,
            template="",
            qr_enabled=True,
        )

        style = build_stamp_style(
            appearance,
            input_path=pdf,
            signer_name="Test Signer",
            template_override="",
            page_rotation=0,
            qr_payload=self._payload(),
        )

        assert style is not None
        assert style.background is None
        assert not bad_stamp.exists()

    def test_raw_stamp_renderer_uses_appearance_dimensions(self):
        from pdfsigner.core.signer.stamp_builder import render_raw_stamp_image

        appearance = SignatureAppearance(
            visible=True,
            template="",
            width_mm=35,
            height_mm=15,
            show_name=False,
            show_date=False,
        )
        image = render_raw_stamp_image(appearance)
        assert image is not None
        assert image.size == (_mm_to_px(35), _mm_to_px(15))

    def test_raw_stamp_renderer_applies_qr_and_image_settings(self, tmp_path):
        from pdfsigner.core.signer.stamp_builder import render_raw_stamp_image

        pdf = self._doc(tmp_path)
        qr_appearance = SignatureAppearance(
            visible=True,
            template="",
            width_mm=50,
            height_mm=20,
            qr_enabled=True,
            show_name=False,
            show_date=False,
        )
        qr_image = render_raw_stamp_image(
            qr_appearance,
            input_path=pdf,
            signer_name="Test Signer",
        )
        assert qr_image is not None
        assert qr_image.size == (_mm_to_px(50), _mm_to_px(20))

        image_file = tmp_path / "stamp.png"
        Image.new("RGB", (60, 30), color=(10, 120, 200)).save(image_file)
        image_appearance = SignatureAppearance(
            visible=True,
            template="",
            width_mm=40,
            height_mm=18,
            image_path=image_file,
            show_name=False,
            show_date=False,
        )
        image = render_raw_stamp_image(image_appearance)
        assert image is not None
        assert image.size == (_mm_to_px(40), _mm_to_px(18))
