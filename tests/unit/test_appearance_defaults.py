"""Tests for the shared signature appearance defaults resolver."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import pytest

from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer.appearance_defaults import (
    TEXT_STAMP_VALUE,
    appearance_from_settings,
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
    }
    values.update(overrides)
    return SimpleNamespace(**values)


class TestAppearanceFromSettings:
    def test_defaults_are_invisible_when_default_visible_false(self):
        appearance = appearance_from_settings(_settings())

        assert isinstance(appearance, SignatureAppearance)
        assert appearance.visible is False
        assert appearance.template == ""
        assert appearance.page == "last"
        assert appearance.width_mm == 50
        assert appearance.height_mm == 20
        assert appearance.image_path is None
        assert appearance.qr_enabled is False
        assert appearance.qr_position == "left"
        assert appearance.position_preference is PositionPreference.AUTO

    def test_default_visible_true_applies_page_size_image_and_qr_settings(self, tmp_path: Path):
        image = tmp_path / "signature.png"
        image.write_bytes(b"png")
        appearance = appearance_from_settings(
            _settings(
                default_visible=True,
                default_page="first",
                signature_width_mm=42,
                signature_height_mm=18,
                signature_image_path=image,
                qr_enabled=True,
                qr_position="right",
            )
        )

        assert appearance.visible is True
        assert appearance.template == ""
        assert appearance.page == "first"
        assert appearance.width_mm == 42
        assert appearance.height_mm == 18
        assert appearance.image_path == image
        assert appearance.qr_enabled is True
        assert appearance.qr_position == "right"

    def test_selected_template_controls_dimensions_and_image(self, tmp_path: Path):
        image = tmp_path / "raw.png"
        appearance = appearance_from_settings(
            _settings(
                default_visible=True,
                default_page="all",
                signature_template="corporate",
                signature_width_mm=90,
                signature_height_mm=40,
                signature_image_path=image,
                qr_enabled=False,
                qr_position="right",
            )
        )

        assert appearance.visible is True
        assert appearance.template == "corporate"
        assert appearance.page == "all"
        assert appearance.width_mm == 60
        assert appearance.height_mm == 25
        assert appearance.image_path is None
        assert appearance.qr_enabled is False
        assert appearance.qr_position == "right"

    def test_explicit_image_path_is_ignored_when_template_is_selected(self, tmp_path: Path):
        image = tmp_path / "override.png"
        image.write_bytes(b"png")
        appearance = appearance_from_settings(
            _settings(default_visible=True, signature_template="corporate"),
            image_path=image,
        )

        assert appearance.template == "corporate"
        assert appearance.image_path is None

    def test_template_with_qr_keeps_qr_even_when_raw_setting_disabled(self):
        appearance = appearance_from_settings(
            _settings(default_visible=True, signature_template="with_qr", qr_enabled=False)
        )

        assert appearance.template == "with_qr"
        assert appearance.width_mm == 70
        assert appearance.height_mm == 25
        assert appearance.qr_enabled is True

    def test_qr_setting_overlays_template_without_qr(self):
        appearance = appearance_from_settings(
            _settings(default_visible=True, signature_template="corporate", qr_enabled=True)
        )

        assert appearance.template == "corporate"
        assert appearance.qr_enabled is True

    def test_text_stamp_value_is_normalized_to_no_template(self):
        appearance = appearance_from_settings(
            _settings(default_visible=True),
            template=TEXT_STAMP_VALUE,
            width_mm=65,
            height_mm=24,
        )

        assert appearance.visible is True
        assert appearance.template == ""
        assert appearance.width_mm == 65
        assert appearance.height_mm == 24

    def test_explicit_overrides_win_over_settings_and_template(self, tmp_path: Path):
        settings_image = tmp_path / "settings.png"
        override_image = tmp_path / "override.png"
        override_image.write_bytes(b"png")

        appearance = appearance_from_settings(
            _settings(
                default_visible=False,
                default_page="last",
                signature_template="corporate",
                signature_width_mm=90,
                signature_height_mm=40,
                signature_image_path=settings_image,
                qr_enabled=False,
                qr_position="right",
            ),
            visible=True,
            page="2",
            qr_enabled=True,
            template="",
            position="bottom_left",
            width_mm=35,
            height_mm=15,
            image_path=override_image,
        )

        assert appearance.visible is True
        assert appearance.template == ""
        assert appearance.page == "2"
        assert appearance.width_mm == 35
        assert appearance.height_mm == 15
        assert appearance.image_path == override_image
        assert appearance.qr_enabled is True
        assert appearance.qr_position == "right"
        assert appearance.position_preference is PositionPreference.BOTTOM_LEFT

    def test_explicit_width_and_height_override_selected_template_dimensions(self):
        appearance = appearance_from_settings(
            _settings(default_visible=True, signature_template="corporate"),
            width_mm=80,
            height_mm=30,
        )

        assert appearance.template == "corporate"
        assert appearance.width_mm == 80
        assert appearance.height_mm == 30

    def test_explicit_visible_false_wins_even_with_visible_template(self):
        appearance = appearance_from_settings(
            _settings(default_visible=True, signature_template="corporate"),
            visible=False,
        )

        assert appearance.visible is False

    def test_missing_template_falls_back_without_raising(self, tmp_path: Path):
        image = tmp_path / "raw.png"
        appearance = appearance_from_settings(
            _settings(
                default_visible=True,
                default_page="first",
                signature_template="does_not_exist",
                signature_width_mm=48,
                signature_height_mm=21,
                signature_image_path=image,
                qr_enabled=True,
            )
        )

        assert appearance.visible is True
        assert appearance.template == "does_not_exist"
        assert appearance.width_mm == 48
        assert appearance.height_mm == 21
        assert appearance.image_path == image
        assert appearance.qr_enabled is True

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            (None, PositionPreference.AUTO),
            ("auto", PositionPreference.AUTO),
            ("top_right", PositionPreference.TOP_RIGHT),
            ("custom", PositionPreference.AUTO),
            ("invalid", PositionPreference.AUTO),
            (PositionPreference.BOTTOM_CENTER, PositionPreference.BOTTOM_CENTER),
            (PositionPreference.CUSTOM, PositionPreference.AUTO),
        ],
    )
    def test_position_override_is_coerced(self, raw, expected):
        appearance = appearance_from_settings(_settings(), position=raw)

        assert appearance.position_preference is expected

    def test_settings_without_appearance_attributes_still_resolves(self):
        appearance = appearance_from_settings(SimpleNamespace(signature_template="default"))

        assert appearance.visible is True
        assert appearance.template == "default"
        assert appearance.width_mm == 50
        assert appearance.height_mm == 20
        assert appearance.page == "last"

    def test_signature_appearance_normalizes_text_stamp_pseudo_template(self):
        appearance = SignatureAppearance(visible=True, template=TEXT_STAMP_VALUE)

        assert appearance.template == ""


class TestBuildStampStyleNoImplicitSettings:
    def test_stamp_builder_uses_appearance_template_not_settings(self, monkeypatch):
        from PIL import Image

        from pdfsigner.core.signer import stamp_builder

        def fail_get_settings(*args, **kwargs):
            raise AssertionError("stamp builder must not consult global settings")

        monkeypatch.setattr(
            "pdfsigner.config.settings.get_settings",
            fail_get_settings,
        )
        appearance = SignatureAppearance(visible=True, template="")
        style = stamp_builder.build_stamp_style(appearance)

        assert style is not None
        assert style.background is None
        assert style.stamp_text == "Signed by: %(signer)s\nDate: %(ts)s"

        rendered = Image.new("RGB", (10, 10), color="white")
        calls: list[str] = []

        def fake_render(template_name, *args, **kwargs):
            calls.append(template_name)
            return rendered

        monkeypatch.setattr(stamp_builder, "render_template_stamp_image", fake_render)
        template_appearance = SignatureAppearance(visible=True, template="corporate")
        template_style = stamp_builder.build_stamp_style(template_appearance)

        assert template_style is not None
        assert calls == ["corporate"]

    def test_render_stamp_image_uses_appearance_template_not_settings(self, tmp_path, monkeypatch):
        from PIL import Image

        from pdfsigner.core.signer import stamp_builder

        rendered = Image.new("RGB", (120, 40), color="white")
        calls: list[str] = []

        def fake_render(template_name, *args, **kwargs):
            calls.append(template_name)
            return rendered.copy()

        def fail_get_settings(*args, **kwargs):
            raise AssertionError("stamp rendering must not consult global settings")

        monkeypatch.setattr(stamp_builder, "render_template_stamp_image", fake_render)
        monkeypatch.setattr("pdfsigner.config.settings.get_settings", fail_get_settings)

        image = stamp_builder.render_stamp_image(
            SignatureAppearance(visible=True, template="minimal"),
            input_path=tmp_path / "doc.pdf",
            signer_name="Signer",
            organization="Org",
        )

        assert image is not None
        assert calls == ["minimal"]


class TestAPISigningAppearance:
    def test_schema_leaves_appearance_fields_unset_by_default(self):
        from pdfsigner.api.schemas.sign import SignRequest

        request = SignRequest()

        assert request.visible_signature is None
        assert request.signature_page is None

    def test_signing_service_applies_settings_defaults_and_explicit_overrides(
        self, tmp_path: Path, monkeypatch
    ):
        import asyncio
        from unittest.mock import Mock

        from pydantic import SecretStr

        from pdfsigner.api.schemas.sign import SignRequest
        from pdfsigner.api.services.signing_service import SigningService
        from pdfsigner.core.signer.pdf_signer import SigningResult

        settings = SimpleNamespace(
            output_suffix="_signed",
            default_visible=True,
            default_page="all",
            signature_width_mm=55,
            signature_height_mm=23,
            signature_image_path=None,
            qr_enabled=True,
            qr_position="right",
            signature_template="corporate",
            tsa_url="",
            tsa_username=None,
            tsa_password=None,
            archive_ts_enabled=False,
            archive_ts_auto=False,
            archive_ts_tsa_urls=[],
        )
        p12 = tmp_path / "dummy.p12"
        p12.write_bytes(b"dummy")
        p12.chmod(0o600)
        api_settings = SimpleNamespace(
            signing_backend="pkcs12",
            pkcs12_path=p12,
            pkcs12_password=SecretStr("x"),
            pkcs11_pin=None,
            pkcs11_pin_file=None,
            signing_max_concurrency=1,
            allow_request_pin=False,
        )
        monkeypatch.setattr(
            "pdfsigner.api.services.signing_service.get_settings",
            lambda: settings,
        )
        monkeypatch.setattr(
            "pdfsigner.api.services.signing_service.get_api_settings",
            lambda: api_settings,
        )
        monkeypatch.setattr(
            "pdfsigner.api.services.signing_service.create_pkcs12_signer",
            lambda path, password: Mock(),
        )
        service = SigningService()
        captured: list[SignatureAppearance] = []

        class FakePDFSigner:
            def __init__(self, *args, **kwargs):
                pass

            def sign_pdf(self, **kwargs):
                captured.append(kwargs["appearance"])
                return SigningResult(
                    success=True,
                    input_path=kwargs["input_path"],
                    output_path=kwargs["output_path"],
                )

        monkeypatch.setattr(
            "pdfsigner.api.services.signing_service.PDFSigner",
            FakePDFSigner,
        )

        async def run_request(request):
            input_path = tmp_path / f"{request.signature_page or 'default'}.pdf"
            input_path.write_bytes(b"%PDF-1.4")
            job_id = service.create_job(input_path.name, input_path, "user")
            try:
                await service.sign_pdf_background(job_id, request)
            finally:
                service._jobs.pop(job_id, None)

        asyncio.run(run_request(SignRequest()))
        defaults = captured[-1]
        assert defaults.visible is True
        assert defaults.template == "corporate"
        assert defaults.page == "all"
        assert defaults.width_mm == 60
        assert defaults.height_mm == 25
        assert defaults.qr_enabled is True

        asyncio.run(
            run_request(
                SignRequest(
                    visible_signature=False,
                    signature_page="2",
                )
            )
        )
        explicit = captured[-1]
        assert explicit.visible is False
        assert explicit.page == "2"
        assert explicit.template == "corporate"


def test_render_stamp_image_raw_text_uses_raw_appearance_without_template(
    tmp_path: Path, monkeypatch
):
    from PIL import Image

    from pdfsigner.core.signer import stamp_builder

    def fail_template_render(*args, **kwargs):
        raise AssertionError("text-stamp appearance must not render a template")

    monkeypatch.setattr(stamp_builder, "render_template_stamp_image", fail_template_render)
    appearance = SignatureAppearance(
        visible=True,
        template="",
        page="all",
        width_mm=60,
        height_mm=12,
        show_name=False,
        show_date=False,
    )

    image = stamp_builder.render_stamp_image(
        appearance,
        input_path=_create_two_page_pdf(tmp_path / "two_pages.pdf"),
        signer_name="Test Signer",
        organization="Test Org",
    )

    assert image is not None
    assert isinstance(image, Image.Image)
    assert image.width == pytest.approx(60 / 25.4 * 300, abs=2)
    assert image.height == pytest.approx(12 / 25.4 * 300, abs=2)

def _create_two_page_pdf(path: Path) -> Path:
    import fitz

    doc = fitz.open()
    try:
        for index in range(2):
            page = doc.new_page(width=400, height=600)
            page.insert_text((30, 40), f"Page {index + 1}", fontsize=12)
        doc.save(path)
    finally:
        doc.close()
    return path


def _field_visual_stamps(pdf: Path, width_mm: float, height_mm: float):
    from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
    from pdfsigner.core.signer.signature_field import create_signature_field_with_stamps

    return create_signature_field_with_stamps(
        pdf,
        True,
        "all",
        width_mm,
        height_mm,
        PositionPreference.AUTO,
    ).visual_stamps


def test_render_stamp_image_raw_image_content(tmp_path: Path):
    from PIL import Image

    from pdfsigner.core.signer import stamp_builder

    image_path = tmp_path / "raw_image.png"
    Image.new("RGB", (120, 40), color=(20, 140, 220)).save(image_path)
    appearance = SignatureAppearance(
        visible=True,
        template="",
        page="all",
        width_mm=60,
        height_mm=20,
        image_path=image_path,
        show_name=False,
        show_date=False,
    )

    image = stamp_builder.render_stamp_image(
        appearance,
        input_path=_create_two_page_pdf(tmp_path / "image_pages.pdf"),
        signer_name="Test Signer",
        organization="Test Org",
    )

    assert image is not None
    assert image.width == pytest.approx(60 / 25.4 * 300, abs=2)
    assert image.height == pytest.approx(20 / 25.4 * 300, abs=2)
    pixels = image.convert("RGB").getdata()
    assert any(b > r + 80 for r, _g, b in pixels)


def test_render_stamp_image_raw_qr_content_and_cleans_stamp_temp_file(tmp_path: Path, monkeypatch):
    from PIL import Image

    from pdfsigner.core.signer import stamp_builder
    from pdfsigner.core.stamp import stamp_composer

    def fail_template_render(*args, **kwargs):
        raise AssertionError("raw QR stamp must not render a template")

    monkeypatch.setattr(stamp_builder, "render_template_stamp_image", fail_template_render)
    real_compose = stamp_composer.compose_stamp_with_qr
    raw_stamp_paths: list[Path] = []

    def tracked_compose(*args, **kwargs):
        result = real_compose(*args, **kwargs)
        raw_stamp_paths.append(result)
        return result

    monkeypatch.setattr(stamp_composer, "compose_stamp_with_qr", tracked_compose)
    appearance = SignatureAppearance(
        visible=True,
        template="",
        page="all",
        width_mm=60,
        height_mm=20,
        qr_enabled=True,
        show_name=False,
        show_date=False,
    )

    from pdfsigner.core.stamp.qr_payload import encode_qr_payload

    payload = encode_qr_payload(
        field_name="Signature1",
        cert_der=b"test-cert",
        prefix=b"prefix",
    )
    image = stamp_builder.render_stamp_image(
        appearance,
        input_path=_create_two_page_pdf(tmp_path / "qr_pages.pdf"),
        signer_name="Test Signer",
        organization="Test Org",
        qr_payload=payload,
    )

    assert image is not None
    assert isinstance(image, Image.Image)
    assert image.width == pytest.approx(60 / 25.4 * 300, abs=2)
    assert image.height == pytest.approx(20 / 25.4 * 300, abs=2)
    assert raw_stamp_paths and not raw_stamp_paths[0].exists()


def test_render_stamp_image_preserves_pyhanko_text_style_and_transparency(
    tmp_path: Path, monkeypatch
):
    from pyhanko.pdf_utils.text import TextBoxStyle
    from pyhanko.stamp import TextStampStyle

    from pdfsigner.core.signer import stamp_builder

    style = TextStampStyle(
        stamp_text="Signed by: %(signer)s\nWrapped line",
        border_width=0,
        text_box_style=TextBoxStyle(
            font_size=8,
            leading=10,
            text_color=(0.75, 0.1, 0.1),
        ),
    )
    monkeypatch.setattr(stamp_builder, "build_stamp_style", lambda *args, **kwargs: style)
    appearance = SignatureAppearance(
        visible=True,
        template="",
        width_mm=60,
        height_mm=20,
        show_name=False,
        show_date=False,
    )

    image = stamp_builder.render_stamp_image(
        appearance,
        input_path=_create_two_page_pdf(tmp_path / "style_pages.pdf"),
        signer_name="A Very Long Signer Name That Must Keep Style",
        organization="Test Org",
    )

    assert image is not None
    assert image.mode == "RGBA"
    assert image.getpixel((0, 0))[3] == 0
    pixels = list(image.getdata())
    assert any(
        alpha > 0 and red > green + 20 and red > blue + 20 for red, green, blue, alpha in pixels
    )
    assert not any(
        red > 245 and green > 245 and blue > 245 and alpha > 10
        for red, green, blue, alpha in pixels
    )


def test_legacy_pymupdf_rewrite_stubs_raise_and_leave_input_untouched(tmp_path: Path):
    import fitz
    from PIL import Image

    from pdfsigner.core.signer import signing_pipeline, stamp_builder
    from pdfsigner.exceptions import SigningError

    pdf = _create_two_page_pdf(tmp_path / "legacy.pdf")
    original = pdf.read_bytes()
    stamp_png = tmp_path / "stamp.png"
    Image.new("RGB", (60, 30), color="red").save(stamp_png)
    stamps = _field_visual_stamps(pdf, 50, 20)
    output = tmp_path / "stamped.pdf"

    with pytest.raises(SigningError):
        signing_pipeline.preprocess_pdf_with_stamps(
            pdf,
            stamps,
            None,
            "Test Signer",
            SignatureAppearance(visible=True, template="default", page="all"),
            "Test Org",
        )
    with pytest.raises(SigningError):
        stamp_builder.add_visual_stamps_to_pdf(pdf, output, stamps, stamp_png)

    assert pdf.read_bytes() == original
    assert not output.exists()
    assert not list(tmp_path.glob(".*.tmp.*"))
    with fitz.open(pdf) as doc:
        assert doc.page_count == 2
