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

    def test_preprocess_uses_appearance_template_not_settings(self, tmp_path, monkeypatch):
        from pdfsigner.core.signer import signing_pipeline

        pdf = tmp_path / "doc.pdf"
        pdf.write_bytes(b"%PDF-1.4")
        stamps = [SimpleNamespace(page=1, x=0, y=0, width=10, height=10)]
        calls: list[str] = []

        def fake_render(template_name, *args, **kwargs):
            calls.append(template_name)
            return None

        def fail_get_settings(*args, **kwargs):
            raise AssertionError("preprocess must not consult global settings")

        monkeypatch.setattr(signing_pipeline, "render_template_stamp", fake_render)
        monkeypatch.setattr("pdfsigner.config.settings.get_settings", fail_get_settings)

        result = signing_pipeline.preprocess_pdf_with_stamps(
            pdf,
            stamps,
            None,
            "Signer",
            SignatureAppearance(visible=True, template="minimal"),
            "Org",
        )

        assert result == (pdf, None)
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


def test_preprocess_raw_text_stamp_renders_raw_appearance_without_default_template(
    tmp_path: Path, monkeypatch
):
    import fitz

    from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
    from pdfsigner.core.signer.signature_field import create_signature_field_with_stamps
    from pdfsigner.core.signer.signing_pipeline import preprocess_pdf_with_stamps

    pdf = tmp_path / "two_pages.pdf"
    doc = fitz.open()
    try:
        for index in range(2):
            page = doc.new_page(width=400, height=600)
            page.insert_text((30, 40), f"Page {index + 1}", fontsize=12)
        doc.save(pdf)
    finally:
        doc.close()

    def fail_template_render(*args, **kwargs):
        raise AssertionError("text-stamp appearance must not render a template")

    monkeypatch.setattr(
        "pdfsigner.core.signer.signing_pipeline.render_template_stamp",
        fail_template_render,
    )
    appearance = SignatureAppearance(
        visible=True,
        template="",
        page="all",
        width_mm=60,
        height_mm=12,
        show_name=False,
        show_date=False,
    )
    field_result = create_signature_field_with_stamps(
        pdf,
        True,
        "all",
        60,
        12,
        PositionPreference.AUTO,
    )
    assert len(field_result.visual_stamps) == 1

    stamped_pdf, temp_pdf = preprocess_pdf_with_stamps(
        pdf,
        field_result.visual_stamps,
        None,
        "Test Signer",
        appearance,
        "Test Org",
    )

    assert temp_pdf == stamped_pdf
    assert stamped_pdf != pdf
    try:
        with fitz.open(stamped_pdf) as stamped:
            infos = stamped[1].get_image_info()
            assert infos
            bbox = infos[0]["bbox"]
            assert bbox[2] - bbox[0] == pytest.approx(60 * 72 / 25.4, abs=3.0)
            assert bbox[3] - bbox[1] == pytest.approx(12 * 72 / 25.4, abs=3.0)
    finally:
        stamped_pdf.unlink(missing_ok=True)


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


def test_preprocess_raw_image_stamp_content_and_cleans_stamp_temp_file(tmp_path: Path, monkeypatch):
    import fitz
    from PIL import Image

    from pdfsigner.core.signer import signing_pipeline
    from pdfsigner.core.signer.signing_pipeline import preprocess_pdf_with_stamps

    pdf = _create_two_page_pdf(tmp_path / "image_pages.pdf")
    image_path = tmp_path / "raw_image.png"
    Image.new("RGB", (120, 40), color=(20, 140, 220)).save(image_path)
    monkeypatch.setattr(
        signing_pipeline,
        "render_template_stamp",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("raw image stamp must not render a template")
        ),
    )
    real_render_raw = signing_pipeline.render_raw_stamp
    raw_stamp_paths: list[Path | None] = []

    def tracked_render_raw(*args, **kwargs):
        result = real_render_raw(*args, **kwargs)
        raw_stamp_paths.append(result)
        return result

    monkeypatch.setattr(signing_pipeline, "render_raw_stamp", tracked_render_raw)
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
    stamps = _field_visual_stamps(pdf, 60, 20)

    stamped_pdf, temp_pdf = preprocess_pdf_with_stamps(
        pdf,
        stamps,
        None,
        "Test Signer",
        appearance,
        "Test Org",
    )

    assert temp_pdf == stamped_pdf
    assert raw_stamp_paths and raw_stamp_paths[0] is not None
    assert not raw_stamp_paths[0].exists()
    try:
        with fitz.open(stamped_pdf) as stamped:
            infos = stamped[1].get_image_info()
            assert infos
            bbox = infos[0]["bbox"]
            assert bbox[2] - bbox[0] == pytest.approx(60 * 72 / 25.4, abs=3.0)
            assert bbox[3] - bbox[1] == pytest.approx(20 * 72 / 25.4, abs=3.0)
    finally:
        stamped_pdf.unlink(missing_ok=True)


def test_preprocess_raw_qr_stamp_content_and_cleans_stamp_temp_file(tmp_path: Path, monkeypatch):
    import fitz

    from pdfsigner.core.signer import signing_pipeline
    from pdfsigner.core.signer.signing_pipeline import preprocess_pdf_with_stamps

    pdf = _create_two_page_pdf(tmp_path / "qr_pages.pdf")
    monkeypatch.setattr(
        signing_pipeline,
        "render_template_stamp",
        lambda *args, **kwargs: (_ for _ in ()).throw(
            AssertionError("raw QR stamp must not render a template")
        ),
    )
    real_render_raw = signing_pipeline.render_raw_stamp
    raw_stamp_paths: list[Path | None] = []

    def tracked_render_raw(*args, **kwargs):
        result = real_render_raw(*args, **kwargs)
        raw_stamp_paths.append(result)
        return result

    monkeypatch.setattr(signing_pipeline, "render_raw_stamp", tracked_render_raw)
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
    stamps = _field_visual_stamps(pdf, 60, 20)

    stamped_pdf, temp_pdf = preprocess_pdf_with_stamps(
        pdf,
        stamps,
        None,
        "Test Signer",
        appearance,
        "Test Org",
    )

    assert temp_pdf == stamped_pdf
    assert raw_stamp_paths and raw_stamp_paths[0] is not None
    assert not raw_stamp_paths[0].exists()
    try:
        with fitz.open(stamped_pdf) as stamped:
            infos = stamped[1].get_image_info()
            assert infos
            bbox = infos[0]["bbox"]
            assert bbox[2] - bbox[0] == pytest.approx(60 * 72 / 25.4, abs=3.0)
            assert bbox[3] - bbox[1] == pytest.approx(20 * 72 / 25.4, abs=3.0)
    finally:
        stamped_pdf.unlink(missing_ok=True)


@pytest.mark.parametrize("mode", ["raw", "template"])
def test_preprocess_failure_cleans_stamp_png_and_temp_pdf(tmp_path: Path, monkeypatch, mode: str):
    import tempfile

    from PIL import Image

    from pdfsigner.core.signer import signing_pipeline
    from pdfsigner.core.signer.signing_pipeline import preprocess_pdf_with_stamps

    pdf = _create_two_page_pdf(tmp_path / f"{mode}_failure.pdf")
    stamp_png = tmp_path / f"{mode}_stamp.png"
    Image.new("RGB", (60, 30), color="red").save(stamp_png)
    if mode == "raw":
        monkeypatch.setattr(
            signing_pipeline,
            "render_raw_stamp",
            lambda *args, **kwargs: stamp_png,
        )
        appearance = SignatureAppearance(
            visible=True,
            template="",
            page="all",
            width_mm=50,
            height_mm=20,
        )
    else:
        monkeypatch.setattr(
            signing_pipeline,
            "render_template_stamp",
            lambda *args, **kwargs: stamp_png,
        )
        appearance = SignatureAppearance(
            visible=True,
            template="default",
            page="all",
            width_mm=50,
            height_mm=20,
        )
    stamps = _field_visual_stamps(pdf, 50, 20)

    created_pdfs: list[Path] = []

    def tracking_mkstemp(*args, **kwargs):
        fd, name = real_mkstemp(*args, **kwargs)
        created_pdfs.append(Path(name))
        return fd, name

    real_mkstemp = tempfile.mkstemp
    monkeypatch.setattr(tempfile, "mkstemp", tracking_mkstemp)
    monkeypatch.setattr(
        signing_pipeline,
        "add_visual_stamps_to_pdf",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("stamp failure")),
    )

    with pytest.raises(RuntimeError, match="stamp failure"):
        preprocess_pdf_with_stamps(
            pdf,
            stamps,
            None,
            "Test Signer",
            appearance,
            "Test Org",
        )

    assert not stamp_png.exists()
    assert len(created_pdfs) == 1
    assert not created_pdfs[0].exists()
