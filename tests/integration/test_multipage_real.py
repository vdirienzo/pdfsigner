"""Real integration tests for incremental multi-page visual stamps."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from PIL import Image, ImageDraw
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.crypt import AuthStatus
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign.fields import SigFieldSpec, append_signature_field
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    resolve_custom_display_rect,
)
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.pdf_security import authenticate_reader
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance
from pdfsigner.core.signer.signature_field import StampPosition
from pdfsigner.core.signer.signature_fields import list_signature_fields
from tests.fixtures.test_certificates import create_basic_pkcs12

OWNER_PASSWORD = "owner-secret"  # noqa: S105
USER_PASSWORD = "user-secret"  # noqa: S105
MM_TO_PT = 72.0 / 25.4
STAMP_WIDTH_PT = 100.0
STAMP_HEIGHT_PT = 50.0


def _settings(**overrides):
    values = {
        "output_suffix": "_signed",
        "output_overwrite": False,
        "ltv_enabled": False,
        "ltv_fail_open": True,
        "ltv_ocsp_timeout": 10,
        "ltv_crl_timeout": 30,
        "ltv_prefer_ocsp": True,
        "archive_ts_enabled": False,
        "archive_ts_auto": False,
        "tsa_url": "",
        "archive_ts_tsa_urls": [],
        "signature_template": "",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.fixture(autouse=True)
def _patch_settings(monkeypatch):
    settings = _settings()
    monkeypatch.setattr(
        "pdfsigner.core.signer.pdf_signer.get_settings",
        lambda: settings,
    )
    monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
    monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)
    return settings


@pytest.fixture(scope="module")
def p12_signer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("multipage_signer")
    path, password = create_basic_pkcs12(directory / "signer.p12")
    return create_pkcs12_signer(path, password)


LONG_SIGNER_NAME = "Doctor Maximiliano Alberto de la Cruz Fernández"


@pytest.fixture(scope="module")
def long_name_signer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("multipage_long_signer")
    path, password = create_basic_pkcs12(
        directory / "long_signer.p12",
        common_name=LONG_SIGNER_NAME,
    )
    return create_pkcs12_signer(path, password)


def _create_pdf(
    path: Path,
    *,
    pages: int = 3,
    rotations: list[int] | None = None,
    text: bool = True,
    background: tuple[float, float, float] | None = None,
) -> Path:
    doc = fitz.open()
    try:
        for index in range(pages):
            page = doc.new_page(width=400, height=600)
            if background is not None:
                page.draw_rect(
                    fitz.Rect(0, 0, 400, 600),
                    color=None,
                    fill=background,
                )
            if text:
                page.insert_text((30, 40), f"Page {index + 1}", fontsize=12)
            rotation = rotations[index] if rotations else 0
            if rotation:
                page.set_rotation(rotation)
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _create_encrypted_pdf(
    path: Path,
    *,
    rotations: list[int | None] | None = None,
    permissions: StandardPermissions = StandardPermissions.ALLOW_PRINTING,
    user_password: str = USER_PASSWORD,
) -> Path:
    writer = PdfFileWriter()
    for rotation in rotations or [None]:
        page = generic.DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Page"),
                pdf_name("/MediaBox"): generic.ArrayObject(
                    [generic.NumberObject(value) for value in (0, 0, 612, 792)]
                ),
                pdf_name("/Resources"): generic.DictionaryObject(),
            }
        )
        if rotation:
            page[pdf_name("/Rotate")] = generic.NumberObject(rotation)
        writer.insert_page(page)
    writer.encrypt(OWNER_PASSWORD, user_password, perms=permissions)
    with path.open("wb") as output:
        writer.write(output)
    return path


def _add_existing_field_pdf(base_pdf: Path, output_pdf: Path) -> Path:
    with base_pdf.open("rb") as stream:
        writer = IncrementalPdfFileWriter(stream, strict=False)
        append_signature_field(
            writer,
            SigFieldSpec(
                sig_field_name="ExistingSig",
                on_page=0,
                box=(60, 80, 260, 140),
            ),
        )
        with output_pdf.open("wb") as output:
            writer.write(output)
    return output_pdf


def _quadrant_image(width: int = 200, height: int = 100) -> Image.Image:
    image = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(image)
    half_w = width // 2
    half_h = height // 2
    draw.rectangle((0, 0, half_w - 1, half_h - 1), fill=(255, 0, 0))
    draw.rectangle((half_w, 0, width - 1, half_h - 1), fill=(0, 255, 0))
    draw.rectangle((0, half_h, half_w - 1, height - 1), fill=(0, 0, 255))
    draw.rectangle((half_w, half_h, width - 1, height - 1), fill=(255, 255, 0))
    return image


def _validate_all_signatures(path: Path, signer, password: str | None = None) -> list:
    context = ValidationContext(trust_roots=[signer.signing_cert])
    with path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        if reader.encrypted:
            assert password is not None
            reader.decrypt(password)
        signatures = list(reader.embedded_regular_signatures)
        statuses = [
            validate_pdf_signature(signature, signer_validation_context=context)
            for signature in signatures
        ]
    assert statuses
    for status in statuses:
        assert status.intact is True
        assert status.valid is True
    return statuses


def _resolve_pdf_object(obj):
    seen: set[int] = set()
    while obj is not None and hasattr(obj, "get_object") and id(obj) not in seen:
        seen.add(id(obj))
        obj = obj.get_object()
    return obj


def _page_stamp_present(path: Path, page_index: int, password: str | None = None) -> bool:
    with path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        authenticate_reader(reader, password)
        page_ref, _resources_ref = reader.find_page_for_modification(page_index)
        page = _resolve_pdf_object(page_ref.get_object())
        try:
            resources = _resolve_pdf_object(page.get("/Resources"))
        except KeyError:
            resources = None
        if resources is None:
            return False
        xobjects = _resolve_pdf_object(resources.get("/XObject"))
        if xobjects is None:
            return False
        try:
            keys = list(xobjects.keys())
        except AttributeError:
            return False
        return any(str(name).startswith("/Stamp") for name in keys)


def _page_content_streams(path: Path, page_index: int, password: str | None = None) -> list[bytes]:
    with path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        authenticate_reader(reader, password)
        page_ref, _resources_ref = reader.find_page_for_modification(page_index)
        page = _resolve_pdf_object(page_ref.get_object())
        try:
            contents = _resolve_pdf_object(page.raw_get("/Contents"))
        except KeyError:
            return []
        if isinstance(contents, generic.ArrayObject):
            items = contents
        else:
            items = [contents]
        data: list[bytes] = []
        for item in items:
            obj = _resolve_pdf_object(item)
            if isinstance(obj, generic.StreamObject):
                data.append(obj.data)
        return data


def _render_page_image(path: Path, page_index: int, password: str | None = None) -> Image.Image:
    with fitz.open(str(path)) as doc:
        if doc.needs_pass:
            assert password is not None
            assert doc.authenticate(password)
        pixmap = doc[page_index].get_pixmap(alpha=False)
        return Image.frombytes("RGB", (pixmap.width, pixmap.height), pixmap.samples)


def _colored_bbox(image: Image.Image) -> tuple[int, int, int, int]:
    xs: list[int] = []
    ys: list[int] = []
    for y in range(image.height):
        for x in range(image.width):
            r, g, b = image.getpixel((x, y))
            if max(r, g, b) - min(r, g, b) > 80:
                xs.append(x)
                ys.append(y)
    assert xs and ys, "Expected rendered visual stamp ink"
    return (min(xs), min(ys), max(xs) + 1, max(ys) + 1)


def _assert_color(actual: tuple[int, int, int], expected: tuple[int, int, int]) -> None:
    assert all(abs(a - e) <= 80 for a, e in zip(actual, expected, strict=True)), (
        actual,
        expected,
    )


def _assert_no_temp_outputs(directory: Path) -> None:
    assert not list(directory.glob(".*.tmp.*"))


def test_all_pages_three_page_pdf_has_one_sig_and_visual_copies(tmp_path: Path, p12_signer) -> None:
    input_path = _create_pdf(tmp_path / "three_pages.pdf", pages=3)
    original = input_path.read_bytes()
    output_path = tmp_path / "signed.pdf"
    appearance = SignatureAppearance(
        visible=True,
        page="all",
        width_mm=60,
        height_mm=25,
    )

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=appearance,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert result.output_path == output_path
    assert any("visual-only" in warning.lower() for warning in result.warnings)
    assert input_path.read_bytes() == original
    assert output_path.read_bytes().startswith(original)
    _validate_all_signatures(output_path, p12_signer)
    with output_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        signatures = list(reader.embedded_regular_signatures)
    assert [signature.field_name for signature in signatures] == ["Signature1"]
    assert [field.name for field in list_signature_fields(output_path)] == ["Signature1"]

    # Extra pages contain the incremental marker streams/form XObjects; the
    # signed page keeps the single real signature widget.
    assert _page_stamp_present(output_path, 1) is True
    assert _page_stamp_present(output_path, 2) is True
    for page_index in (1, 2):
        streams = _page_content_streams(output_path, page_index)
        assert len(streams) >= 4
        assert any(b"/Stamp" in stream for stream in streams)
    with fitz.open(str(output_path)) as doc:
        assert doc.page_count == 3
        assert doc[1].get_image_info()
        assert doc[2].get_image_info()
    _assert_no_temp_outputs(tmp_path)


def test_prior_signed_pdf_preserves_old_signature_after_multipage_signature(
    tmp_path: Path, p12_signer
) -> None:
    input_path = _create_pdf(tmp_path / "input.pdf", pages=3)
    first_output = tmp_path / "first.pdf"
    second_output = tmp_path / "second.pdf"

    first = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=first_output,
        appearance=SignatureAppearance(visible=True, page="first", width_mm=60, height_mm=25),
        embed_ltv=False,
    )
    assert first.success is True, first.error
    first_bytes = first_output.read_bytes()

    second = PDFSigner(signer=p12_signer).sign_pdf(
        first_output,
        output_path=second_output,
        appearance=SignatureAppearance(visible=True, page="all", width_mm=60, height_mm=25),
        embed_ltv=False,
    )

    assert second.success is True, second.error
    assert first_output.read_bytes() == first_bytes
    assert second_output.read_bytes().startswith(first_bytes)
    statuses = _validate_all_signatures(second_output, p12_signer)
    assert len(statuses) == 2
    with second_output.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        field_names = [sig.field_name for sig in reader.embedded_regular_signatures]
    assert field_names == ["Signature1", "Signature2"]
    assert _page_stamp_present(second_output, 1) is True
    assert _page_stamp_present(second_output, 2) is True


@pytest.mark.parametrize("rotations", [[0, 90, 180, 270]])
def test_multipage_visual_stamps_display_upright_on_all_rotations(
    tmp_path: Path, p12_signer, monkeypatch, rotations: list[int]
) -> None:
    from pdfsigner.core.signer import stamp_builder

    input_path = _create_pdf(tmp_path / "rotated.pdf", pages=4, rotations=rotations)
    output_path = tmp_path / "signed.pdf"
    position = CustomPosition(0.35, 0.6)
    with fitz.open(str(input_path)) as doc:
        expected_rects = [
            resolve_custom_display_rect(
                position,
                doc[index].rect.width,
                doc[index].rect.height,
                STAMP_WIDTH_PT,
                STAMP_HEIGHT_PT,
            )
            for index in range(4)
        ]
    quadrant = _quadrant_image()
    monkeypatch.setattr(
        stamp_builder,
        "render_template_stamp_image",
        lambda *args, **kwargs: quadrant.copy(),
    )
    appearance = SignatureAppearance(
        visible=True,
        page="all",
        width_mm=STAMP_WIDTH_PT / MM_TO_PT,
        height_mm=STAMP_HEIGHT_PT / MM_TO_PT,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
    )

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=appearance,
        template_override="test-template",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    _validate_all_signatures(output_path, p12_signer)
    for page_index in range(4):
        image = _render_page_image(output_path, page_index)
        bbox = _colored_bbox(image)
        for actual, expected in zip(bbox, expected_rects[page_index], strict=True):
            assert actual == pytest.approx(expected, abs=3.0), (
                page_index,
                rotations[page_index],
                bbox,
                expected_rects[page_index],
            )
        x0, y0, x1, y1 = expected_rects[page_index]
        mid_x = (x0 + x1) / 2.0
        mid_y = (y0 + y1) / 2.0
        _assert_color(
            image.getpixel((int((x0 + mid_x) / 2), int((y0 + mid_y) / 2))),
            (255, 0, 0),
        )
        _assert_color(
            image.getpixel((int((mid_x + x1) / 2), int((y0 + mid_y) / 2))),
            (0, 255, 0),
        )
        _assert_color(
            image.getpixel((int((x0 + mid_x) / 2), int((mid_y + y1) / 2))),
            (0, 0, 255),
        )
        _assert_color(
            image.getpixel((int((mid_x + x1) / 2), int((mid_y + y1) / 2))),
            (255, 255, 0),
        )


def test_encrypted_multipage_signing_preserves_encryption_and_permissions(
    tmp_path: Path, p12_signer
) -> None:
    input_path = _create_encrypted_pdf(
        tmp_path / "encrypted.pdf",
        rotations=[0, 90, 180],
        permissions=StandardPermissions.ALLOW_PRINTING,
    )
    original = input_path.read_bytes()
    output_path = tmp_path / "signed.pdf"

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=SignatureAppearance(visible=True, page="all", width_mm=60, height_mm=25),
        password=OWNER_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert any("visual-only" in warning.lower() for warning in result.warnings)
    assert input_path.read_bytes() == original
    assert output_path.read_bytes().startswith(original)
    _validate_all_signatures(output_path, p12_signer, password=OWNER_PASSWORD)

    def auth_flags(password: str):
        with output_path.open("rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            assert reader.encrypted is True
            auth = reader.decrypt(password)
            return auth.status, auth.permission_flags

    user_status, user_flags = auth_flags(USER_PASSWORD)
    assert user_status is AuthStatus.USER
    assert user_flags == StandardPermissions.ALLOW_PRINTING
    owner_status, _owner_flags = auth_flags(OWNER_PASSWORD)
    assert owner_status is AuthStatus.OWNER
    assert _page_stamp_present(output_path, 1, password=USER_PASSWORD) is True
    assert _page_stamp_present(output_path, 2, password=USER_PASSWORD) is True
    with fitz.open(str(output_path)) as doc:
        assert doc.needs_pass
        assert doc.authenticate(USER_PASSWORD)
        assert doc.page_count == 3
        assert doc[1].get_image_info()
        assert doc[2].get_image_info()
    _assert_no_temp_outputs(tmp_path)


def test_existing_field_mode_never_adds_extra_visual_stamps(tmp_path: Path, p12_signer) -> None:
    base_pdf = _create_pdf(tmp_path / "base.pdf", pages=3)
    input_path = _add_existing_field_pdf(base_pdf, tmp_path / "with_field.pdf")
    original = input_path.read_bytes()
    original_extra_contents = [
        _page_content_streams(input_path, page_index) for page_index in (1, 2)
    ]
    output_path = tmp_path / "signed.pdf"

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        field_name="ExistingSig",
        appearance=SignatureAppearance(visible=True, page="all", width_mm=60, height_mm=25),
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert result.field_name == "ExistingSig"
    assert input_path.read_bytes() == original
    assert output_path.read_bytes().startswith(original)
    assert _page_stamp_present(output_path, 1) is False
    assert _page_stamp_present(output_path, 2) is False
    for page_index in (1, 2):
        assert (
            _page_content_streams(output_path, page_index)
            == original_extra_contents[page_index - 1]
        )
    assert [field.name for field in list_signature_fields(output_path)] == ["ExistingSig"]
    with output_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        assert [sig.field_name for sig in reader.embedded_regular_signatures] == ["ExistingSig"]
    _validate_all_signatures(output_path, p12_signer)


def test_multipage_signing_never_calls_pymupdf_save_or_rewrite_preprocessing(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    input_path = _create_pdf(tmp_path / "three_pages.pdf", pages=3)
    original = input_path.read_bytes()
    output_path = tmp_path / "signed.pdf"

    def forbidden(*args, **kwargs):
        raise AssertionError("PyMuPDF/rewrite path must not run during signing")

    monkeypatch.setattr(fitz.Document, "save", forbidden)
    monkeypatch.setattr(PDFSigner, "_preprocess_pdf_with_stamps", forbidden)
    monkeypatch.setattr(
        "pdfsigner.core.signer.signing_pipeline.preprocess_pdf_with_stamps",
        forbidden,
    )
    monkeypatch.setattr(
        "pdfsigner.core.signer.stamp_builder.add_visual_stamps_to_pdf",
        forbidden,
    )

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=SignatureAppearance(visible=True, page="all", width_mm=60, height_mm=25),
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert input_path.read_bytes() == original
    assert output_path.read_bytes().startswith(original)
    assert _page_stamp_present(output_path, 1) is True
    assert _page_stamp_present(output_path, 2) is True
    assert sorted(path.name for path in tmp_path.iterdir()) == [
        "signed.pdf",
        "three_pages.pdf",
    ]
    _assert_no_temp_outputs(tmp_path)


def test_visual_copy_warning_absent_when_signing_fails(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    input_path = _create_pdf(tmp_path / "three_pages.pdf", pages=3)
    output_path = tmp_path / "signed.pdf"

    def fail_signing(self, *args, **kwargs):
        raise RuntimeError("signing failure")

    monkeypatch.setattr(
        "pdfsigner.core.signer.signing_pipeline.signers.PdfSigner.sign_pdf",
        fail_signing,
    )

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=SignatureAppearance(visible=True, page="all", width_mm=60, height_mm=25),
        embed_ltv=False,
    )

    assert result.success is False
    assert result.output_path is None
    assert not output_path.exists()
    assert not any("visual-only" in warning.lower() for warning in result.warnings)
    _assert_no_temp_outputs(tmp_path)


def test_visual_copy_warning_absent_when_post_sign_failure_aborts_output(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    input_path = _create_pdf(tmp_path / "three_pages.pdf", pages=3)
    output_path = tmp_path / "signed.pdf"
    monkeypatch.setattr(
        "pdfsigner.core.signer.pdf_signer.get_settings",
        lambda: _settings(ltv_enabled=True, ltv_fail_open=False),
    )

    def fail_ltv(*args, **kwargs):
        raise RuntimeError("LTV failure")

    monkeypatch.setattr(PDFSigner, "_embed_ltv_info", fail_ltv)

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=SignatureAppearance(visible=True, page="all", width_mm=60, height_mm=25),
        embed_ltv=True,
    )

    assert result.success is False
    assert result.output_path is None
    assert not output_path.exists()
    assert not any("visual-only" in warning.lower() for warning in result.warnings)
    _assert_no_temp_outputs(tmp_path)


def test_visual_copy_warning_absent_when_stamp_render_fails(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    input_path = _create_pdf(tmp_path / "three_pages.pdf", pages=3)
    output_path = tmp_path / "signed.pdf"
    monkeypatch.setattr(
        "pdfsigner.core.signer.signing_pipeline.render_stamp_image",
        lambda *args, **kwargs: None,
    )

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=SignatureAppearance(visible=True, page="all", width_mm=60, height_mm=25),
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert not any("visual-only" in warning.lower() for warning in result.warnings)
    assert _page_stamp_present(output_path, 1) is False
    assert _page_stamp_present(output_path, 2) is False
    _validate_all_signatures(output_path, p12_signer)


def test_visual_copy_warning_absent_when_all_positions_are_skipped(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    from pdfsigner.core.signer import signature_field as signature_field_module

    input_path = _create_pdf(tmp_path / "three_pages.pdf", pages=3)
    output_path = tmp_path / "signed.pdf"
    original_create = signature_field_module.create_signature_field_with_stamps

    def create_with_skipped_stamp(*args, **kwargs):
        field_result = original_create(*args, **kwargs)
        field_result.visual_stamps = [StampPosition(page=99, x=10, y=10, width=50, height=20)]
        return field_result

    monkeypatch.setattr(
        signature_field_module,
        "create_signature_field_with_stamps",
        create_with_skipped_stamp,
    )

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=SignatureAppearance(visible=True, page="all", width_mm=60, height_mm=25),
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert not any("visual-only" in warning.lower() for warning in result.warnings)
    assert _page_stamp_present(output_path, 1) is False
    assert _page_stamp_present(output_path, 2) is False
    _validate_all_signatures(output_path, p12_signer)


def _crop_stamp_region(image: Image.Image, rect: tuple[float, float, float, float]) -> Image.Image:
    x0, y0, x1, y1 = (int(round(value)) for value in rect)
    return image.crop((x0, y0, x1, y1)).convert("RGB")


def _stamp_ink_mask(image: Image.Image) -> Image.Image:
    mask = Image.new("L", image.size, 0)
    source = image.load()
    target = mask.load()
    for y in range(image.height):
        for x in range(image.width):
            r, g, b = source[x, y]
            # Ignore transparent white/pink page background; everything else is stamp ink.
            if not (r > 230 and g > 180 and b > 180):
                target[x, y] = 255
    return mask


def _mask_iou(first: Image.Image, second: Image.Image) -> float:
    assert first.size == second.size
    first_data = first.tobytes()
    second_data = second.tobytes()
    intersection = 0
    union = 0
    for a, b in zip(first_data, second_data, strict=True):
        a_on = a > 127
        b_on = b > 127
        if a_on or b_on:
            union += 1
            if a_on and b_on:
                intersection += 1
    assert union > 0
    return intersection / union


def _assert_parity_between_pages(
    output_path: Path,
    rects: list[tuple[float, float, float, float]],
    *,
    expect_red: bool = False,
) -> tuple[Image.Image, Image.Image]:
    images = [_render_page_image(output_path, index) for index in range(2)]
    crops = [_crop_stamp_region(images[index], rects[index]) for index in range(2)]
    masks = [_stamp_ink_mask(crop) for crop in crops]
    first_bbox = masks[0].getbbox()
    second_bbox = masks[1].getbbox()
    assert first_bbox is not None and second_bbox is not None
    for actual, expected in zip(first_bbox, second_bbox, strict=True):
        assert actual == pytest.approx(expected, abs=2.0)
    assert _mask_iou(masks[0], masks[1]) > 0.55

    for crop in crops:
        white_pixels = 0
        red_pixels = 0
        for y in range(crop.height):
            for x in range(crop.width):
                r, g, b = crop.getpixel((x, y))
                if r > 245 and g > 245 and b > 245:
                    white_pixels += 1
                if r > 120 and g < 195 and b < 195 and r > g + 30 and r > b + 30:
                    red_pixels += 1
        assert white_pixels == 0, "Stamp background must remain transparent"
        if expect_red:
            assert red_pixels > 20, "Expected styled text color to be preserved"
    return images[0], images[1]


def test_raw_text_visual_copy_parity_with_long_signer_name_transparency_and_rotation(
    tmp_path: Path, long_name_signer
) -> None:
    input_path = _create_pdf(
        tmp_path / "two_pages.pdf",
        pages=2,
        text=False,
        background=(1.0, 0.8, 0.8),
    )
    output_path = tmp_path / "signed.pdf"
    position = CustomPosition(0.4, 0.6)
    with fitz.open(str(input_path)) as doc:
        expected_rects = [
            resolve_custom_display_rect(
                position,
                doc[index].rect.width,
                doc[index].rect.height,
                65.0,
                26.0,
            )
            for index in range(2)
        ]
    appearance = SignatureAppearance(
        visible=True,
        page="all",
        width_mm=65.0 / MM_TO_PT,
        height_mm=26.0 / MM_TO_PT,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
        show_name=True,
        show_date=False,
        template="",
    )

    result = PDFSigner(signer=long_name_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=appearance,
        template_override="",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert any("visual-only" in warning.lower() for warning in result.warnings)
    _assert_parity_between_pages(output_path, expected_rects)
    _validate_all_signatures(output_path, long_name_signer)


def test_raw_text_visual_copy_preserves_custom_style_colors_and_line_layout(
    tmp_path: Path, long_name_signer, monkeypatch
) -> None:
    from pyhanko.pdf_utils.text import TextBoxStyle
    from pyhanko.stamp import TextStampStyle

    from pdfsigner.core.signer import signing_pipeline, stamp_builder

    custom_style = TextStampStyle(
        stamp_text="Signed by:\n%(signer)s",
        border_width=0,
        text_box_style=TextBoxStyle(
            font_size=5,
            leading=7,
            text_color=(0.75, 0.1, 0.1),
        ),
    )
    monkeypatch.setattr(
        stamp_builder,
        "build_stamp_style",
        lambda *args, **kwargs: custom_style,
    )
    monkeypatch.setattr(
        signing_pipeline,
        "build_stamp_style",
        lambda *args, **kwargs: custom_style,
    )
    input_path = _create_pdf(
        tmp_path / "two_pages.pdf",
        pages=2,
        text=False,
        background=(1.0, 0.8, 0.8),
    )
    output_path = tmp_path / "signed.pdf"
    position = CustomPosition(0.4, 0.6)
    width_pt, height_pt = 65.0, 26.0
    with fitz.open(str(input_path)) as doc:
        expected_rects = [
            resolve_custom_display_rect(
                position,
                doc[index].rect.width,
                doc[index].rect.height,
                width_pt,
                height_pt,
            )
            for index in range(2)
        ]
    appearance = SignatureAppearance(
        visible=True,
        page="all",
        width_mm=width_pt / MM_TO_PT,
        height_mm=height_pt / MM_TO_PT,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
        template="",
    )

    result = PDFSigner(signer=long_name_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=appearance,
        template_override="",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    _assert_parity_between_pages(output_path, expected_rects, expect_red=True)
    _validate_all_signatures(output_path, long_name_signer)


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_raw_text_visual_copy_parity_on_rotated_pages(
    tmp_path: Path, p12_signer, rotation: int
) -> None:
    input_path = _create_pdf(
        tmp_path / f"rotated_{rotation}.pdf",
        pages=2,
        rotations=[rotation, rotation],
        text=False,
        background=(1.0, 0.8, 0.8),
    )
    output_path = tmp_path / "signed.pdf"
    position = CustomPosition(0.4, 0.6)
    width_pt, height_pt = 65.0, 26.0
    with fitz.open(str(input_path)) as doc:
        expected_rects = [
            resolve_custom_display_rect(
                position,
                doc[index].rect.width,
                doc[index].rect.height,
                width_pt,
                height_pt,
            )
            for index in range(2)
        ]
    appearance = SignatureAppearance(
        visible=True,
        page="all",
        width_mm=width_pt / MM_TO_PT,
        height_mm=height_pt / MM_TO_PT,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
        show_name=True,
        show_date=False,
        template="",
    )

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=appearance,
        template_override="",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    _assert_parity_between_pages(output_path, expected_rects)
    assert _page_stamp_present(output_path, 1) is True
    _validate_all_signatures(output_path, p12_signer)

    for page_index, expected in enumerate(expected_rects):
        image = _render_page_image(output_path, page_index)
        crop = _crop_stamp_region(image, expected)
        mask = _stamp_ink_mask(crop)
        bbox = mask.getbbox()
        assert bbox is not None
        assert bbox[2] - bbox[0] == pytest.approx(expected[2] - expected[0], abs=4.0)
        assert bbox[3] - bbox[1] == pytest.approx(expected[3] - expected[1], abs=4.0)
