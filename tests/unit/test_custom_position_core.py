"""Tests for custom-position signing integration in the core pipeline."""

from pathlib import Path
from unittest.mock import MagicMock, patch

import fitz
import pytest
from PIL import Image

from pdfsigner.core.pdf_analyzer.content_analyzer import ContentAnalyzer
from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    display_rect_to_pdf_box,
    resolve_custom_display_rect,
)
from pdfsigner.core.pdf_analyzer.position_finder import (
    PositionFinder,
    PositionPreference,
)
from pdfsigner.core.signer.multi_signer import MultiSignatureHandler
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance
from pdfsigner.core.signer.signature_field import (
    StampPosition,
    create_signature_field_specs,
    create_signature_field_with_stamps,
)


def _apply_incremental_test_stamp(
    input_path: Path,
    output_path: Path,
    stamp_positions: list[StampPosition],
    stamp_image: Image.Image,
) -> None:
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter

    from pdfsigner.core.signer import signing_pipeline

    appearance = SignatureAppearance(visible=True, template="", page="all")
    with input_path.open("rb") as stream:
        writer = IncrementalPdfFileWriter(stream, strict=False)
        with patch.object(
            signing_pipeline,
            "render_stamp_image",
            return_value=stamp_image,
        ):
            signing_pipeline._apply_incremental_visual_stamps(
                writer,
                writer.prev,
                stamp_positions,
                appearance,
                input_path,
                "Test Signer",
                "Test Org",
                "test-template",
            )
        with output_path.open("wb") as output:
            writer.write(output)


def _expected_pdf_box(
    page: fitz.Page,
    position: CustomPosition,
    sig_width: float,
    sig_height: float,
) -> tuple[float, float, float, float]:
    display_rect = resolve_custom_display_rect(
        position,
        page.rect.width,
        page.rect.height,
        sig_width,
        sig_height,
    )
    return display_rect_to_pdf_box(page, display_rect)


def test_signature_appearance_validates_custom_invariants() -> None:
    assert PositionPreference.CUSTOM.value == "custom"
    position = CustomPosition(0.25, 0.75)

    with pytest.raises(ValueError):
        SignatureAppearance(visible=True, position_preference=PositionPreference.CUSTOM)

    appearance = SignatureAppearance(
        visible=True,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
    )
    assert appearance.custom_position == position

    with pytest.raises(ValueError):
        SignatureAppearance(
            visible=True,
            position_preference=PositionPreference.BOTTOM_RIGHT,
            custom_position=position,
        )

    with pytest.raises(TypeError):
        SignatureAppearance(
            visible=True,
            position_preference=PositionPreference.CUSTOM,
            custom_position=(0.5, 0.5),  # type: ignore[arg-type]
        )

    invisible = SignatureAppearance(
        visible=False,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
    )
    assert invisible.custom_position is None

    invisible_named = SignatureAppearance(
        visible=False,
        position_preference=PositionPreference.BOTTOM_RIGHT,
        custom_position=position,
    )
    assert invisible_named.custom_position is None

    invisible_without_position = SignatureAppearance(
        visible=False,
        position_preference=PositionPreference.CUSTOM,
    )
    assert invisible_without_position.custom_position is None
    assert SignatureAppearance().custom_position is None


def test_position_finder_custom_uses_display_geometry(tmp_path: Path) -> None:
    pdf_path = tmp_path / "geometry.pdf"
    doc = fitz.open()
    doc.new_page(width=300, height=400)
    rotated = doc.new_page(width=400, height=600)
    rotated.set_cropbox(fitz.Rect(50, 100, 350, 500))
    rotated.set_rotation(90)
    doc.save(str(pdf_path))
    doc.close()

    sig_width = 120.0
    sig_height = 60.0
    positions = [
        CustomPosition(0.5, 0.5),
        CustomPosition(1.0, 1.0),
        CustomPosition(0.0, 0.0),
    ]

    expected: list[tuple[int, CustomPosition, tuple[float, float, float, float]]] = []
    with fitz.open(pdf_path) as expected_doc:
        for page_index in range(len(expected_doc)):
            page = expected_doc[page_index]
            for position in positions:
                expected.append(
                    (
                        page_index,
                        position,
                        _expected_pdf_box(page, position, sig_width, sig_height),
                    )
                )

    corner_result = None
    with ContentAnalyzer(pdf_path) as analyzer:
        finder = PositionFinder(analyzer)
        for page_index, position, expected_box in expected:
            result = finder.find_position(
                page_index,
                sig_width,
                sig_height,
                PositionPreference.CUSTOM,
                custom_position=position,
            )
            assert result.page_number == page_index
            assert result.is_optimal is True
            assert (
                result.x,
                result.y,
                result.x + result.width,
                result.y + result.height,
            ) == pytest.approx(expected_box)
            if page_index == 0 and position == positions[1]:
                corner_result = result

    # Bottom-right corner reaches the page edge: no PAGE_MARGIN is applied.
    assert corner_result is not None
    assert (corner_result.x, corner_result.y) == pytest.approx((180.0, 0.0))


def test_position_finder_custom_without_coords_raises(sample_pdf: Path) -> None:
    with ContentAnalyzer(sample_pdf) as analyzer:
        finder = PositionFinder(analyzer)
        with pytest.raises(ValueError):
            finder.find_position(
                0,
                100.0,
                50.0,
                PositionPreference.CUSTOM,
            )


def test_position_finder_unknown_preference_raises_instead_of_fallback(
    sample_pdf: Path,
) -> None:
    with ContentAnalyzer(sample_pdf) as analyzer:
        finder = PositionFinder(analyzer)
        with pytest.raises(ValueError):
            finder.find_position(
                0,
                100.0,
                50.0,
                "unknown",  # type: ignore[arg-type]
            )


def test_create_signature_field_with_stamps_custom_multipage(tmp_path: Path) -> None:
    pdf_path = tmp_path / "multipage.pdf"
    doc = fitz.open()
    doc.new_page(width=300, height=400)
    rotated = doc.new_page(width=400, height=600)
    rotated.set_cropbox(fitz.Rect(50, 100, 350, 500))
    rotated.set_rotation(90)
    doc.save(str(pdf_path))
    doc.close()

    position = CustomPosition(0.25, 0.75)
    width_mm = 30.0
    height_mm = 10.0
    sig_width = width_mm * 72 / 25.4
    sig_height = height_mm * 72 / 25.4

    expected_boxes: list[tuple[float, float, float, float]] = []
    with fitz.open(pdf_path) as expected_doc:
        for page_index in range(len(expected_doc)):
            page = expected_doc[page_index]
            expected_boxes.append(_expected_pdf_box(page, position, sig_width, sig_height))

    result = create_signature_field_with_stamps(
        pdf_path,
        True,
        "all",
        width_mm,
        height_mm,
        PositionPreference.CUSTOM,
        custom_position=position,
    )

    assert result.field_spec is not None
    assert result.field_spec.on_page == 0
    assert tuple(result.field_spec.box) == pytest.approx(expected_boxes[0])

    assert len(result.visual_stamps) == 1
    stamp = result.visual_stamps[0]
    assert stamp.page == 1
    assert (
        stamp.x,
        stamp.y,
        stamp.x + stamp.width,
        stamp.y + stamp.height,
    ) == pytest.approx(expected_boxes[1])

    specs = create_signature_field_specs(
        pdf_path,
        True,
        "all",
        width_mm,
        height_mm,
        PositionPreference.CUSTOM,
        custom_position=position,
    )
    assert len(specs) == 1
    assert tuple(specs[0].box) == pytest.approx(expected_boxes[0])


def test_pdf_signer_passes_custom_position(sample_pdf: Path, tmp_path: Path) -> None:
    position = CustomPosition(0.4, 0.6)
    appearance = SignatureAppearance(
        visible=True,
        page="last",
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
    )
    signer = PDFSigner(MagicMock())
    output_path = tmp_path / "signed.pdf"
    mock_settings = MagicMock(
        ltv_enabled=False,
        ltv_fail_open=True,
        archive_ts_enabled=False,
        archive_ts_auto=False,
        tsa_url="",
        archive_ts_tsa_urls=[],
        output_suffix="_signed",
    )
    mock_field_result = MagicMock()
    mock_field_result.field_spec = None
    mock_field_result.visual_stamps = []

    with (
        patch(
            "pdfsigner.core.signer.pdf_signer.get_settings",
            return_value=mock_settings,
        ),
        patch(
            "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps",
            return_value=mock_field_result,
        ) as mock_create,
        patch.object(
            signer,
            "_prepare_signing_context",
            return_value=(MagicMock(), None, "Signer", "Org", 0),
        ),
        patch.object(
            signer,
            "_preprocess_pdf_with_stamps",
            return_value=(sample_pdf, None),
        ),
        patch.object(signer, "_execute_signing", return_value=None),
        patch.object(signer, "_log_signing_success"),
    ):
        result = signer.sign_pdf(
            sample_pdf,
            output_path=output_path,
            appearance=appearance,
            embed_ltv=False,
        )

    assert result.success is True
    assert mock_create.call_count == 1
    assert mock_create.call_args.kwargs["custom_position"] == position


def test_multi_signer_custom_position_and_magicmock_compat(tmp_path: Path) -> None:
    pdf_path = tmp_path / "two_pages.pdf"
    doc = fitz.open()
    doc.new_page(width=300, height=400)
    doc.new_page(width=612, height=792)
    doc.save(str(pdf_path))
    doc.close()

    position = CustomPosition(0.25, 0.75)
    width_mm = 30.0
    height_mm = 10.0
    sig_width = width_mm * 72 / 25.4
    sig_height = height_mm * 72 / 25.4
    appearance = SignatureAppearance(
        visible=True,
        page="last",
        width_mm=width_mm,
        height_mm=height_mm,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
    )

    with fitz.open(pdf_path) as expected_doc:
        last_page = expected_doc[len(expected_doc) - 1]
        expected_custom_box = _expected_pdf_box(last_page, position, sig_width, sig_height)
        page_width = last_page.rect.width

    handler = MultiSignatureHandler()
    mock_validation = MagicMock()
    mock_validation.signatures = []
    with patch.object(handler.validator, "validate", return_value=mock_validation):
        spec, field_name = handler.prepare_for_additional_signature(pdf_path, appearance)

    assert field_name == "Signature1"
    assert spec is not None
    assert spec.on_page == 1
    assert tuple(spec.box) == pytest.approx(expected_custom_box)

    legacy = MagicMock()
    legacy.visible = True
    legacy.page = "last"
    legacy.width_mm = 50.0
    legacy.height_mm = 20.0
    legacy.position_preference = PositionPreference.BOTTOM_RIGHT

    with patch.object(handler.validator, "validate", return_value=mock_validation):
        legacy_spec, legacy_name = handler.prepare_for_additional_signature(pdf_path, legacy)

    assert legacy_name == "Signature1"
    assert legacy_spec is not None
    assert legacy_spec.on_page == 1
    legacy_sig_width = 50.0 * 72 / 25.4
    legacy_sig_height = 20.0 * 72 / 25.4
    margin = PositionFinder.PAGE_MARGIN
    expected_legacy_box = (
        page_width - margin - legacy_sig_width,
        margin,
        page_width - margin,
        margin + legacy_sig_height,
    )
    assert tuple(legacy_spec.box) == pytest.approx(expected_legacy_box)
    assert legacy_spec.box != pytest.approx(expected_custom_box)


@pytest.mark.parametrize("rotation", [90, 180, 270])
def test_add_visual_stamps_rotated_cropbox_lands_in_expected_display_rect(
    tmp_path: Path, rotation: int
) -> None:
    input_path = tmp_path / f"rotated_{rotation}.pdf"
    doc = fitz.open()
    page = doc.new_page(width=400, height=600)
    page.set_cropbox(fitz.Rect(50, 100, 350, 500))
    page.set_rotation(rotation)
    doc.save(str(input_path))
    doc.close()

    position = CustomPosition(0.35, 0.6)
    stamp_width = 100.0
    stamp_height = 50.0
    with fitz.open(input_path) as current_doc:
        current_page = current_doc[0]
        display_rect = resolve_custom_display_rect(
            position,
            current_page.rect.width,
            current_page.rect.height,
            stamp_width,
            stamp_height,
        )
        pdf_box = display_rect_to_pdf_box(current_page, display_rect)

    stamp_position = StampPosition(
        page=0,
        x=pdf_box[0],
        y=pdf_box[1],
        width=pdf_box[2] - pdf_box[0],
        height=pdf_box[3] - pdf_box[1],
    )
    stamp_png = tmp_path / f"stamp_{rotation}.png"
    stamp_image = Image.new("RGB", (40, 20), (255, 0, 0))
    for y in range(10, 20):
        for x in range(40):
            stamp_image.putpixel((x, y), (0, 0, 255))
    stamp_image.save(stamp_png)
    output_path = tmp_path / f"stamped_{rotation}.pdf"

    _apply_incremental_test_stamp(
        input_path,
        output_path,
        [stamp_position],
        stamp_image,
    )

    with fitz.open(output_path) as output_doc:
        output_page = output_doc[0]
        pixmap = output_page.get_pixmap(alpha=False)

    red_pixels: list[tuple[int, int]] = []
    blue_pixels: list[tuple[int, int]] = []
    for y in range(pixmap.height):
        row = y * pixmap.stride
        for x in range(pixmap.width):
            offset = row + x * pixmap.n
            red, green, blue = pixmap.samples[offset : offset + 3]
            if red > 200 and green < 80 and blue < 80:
                red_pixels.append((x, y))
            elif blue > 200 and red < 80 and green < 80:
                blue_pixels.append((x, y))

    assert red_pixels and blue_pixels
    x0, y0, x1, y1 = display_rect
    mid_y = (y0 + y1) / 2.0
    expected_red = (x0, y0, x1, mid_y)
    expected_blue = (x0, mid_y, x1, y1)
    for pixels, expected in (
        (red_pixels, expected_red),
        (blue_pixels, expected_blue),
    ):
        bbox = (
            min(x for x, _ in pixels),
            min(y for _, y in pixels),
            max(x for x, _ in pixels) + 1,
            max(y for _, y in pixels) + 1,
        )
        for actual, expected_value in zip(bbox, expected, strict=True):
            assert abs(actual - expected_value) <= 3.0


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_add_visual_stamps_aspect_mismatch_contains_bottom_left(
    tmp_path: Path, rotation: int
) -> None:
    from pdfsigner.core.pdf_analyzer.page_geometry import fit_stamp_in_box

    input_path = tmp_path / f"visual_aspect_{rotation}.pdf"
    doc = fitz.open()
    page = doc.new_page(width=400, height=600)
    page.set_cropbox(fitz.Rect(50, 100, 350, 500))
    page.set_rotation(rotation)
    doc.save(str(input_path))
    doc.close()

    position = CustomPosition(0.35, 0.6)
    with fitz.open(input_path) as source_doc:
        source_page = source_doc[0]
        field_rect = resolve_custom_display_rect(
            position,
            source_page.rect.width,
            source_page.rect.height,
            100.0,
            50.0,
        )
        pdf_box = display_rect_to_pdf_box(source_page, field_rect)

    stamp_position = StampPosition(
        page=0,
        x=pdf_box[0],
        y=pdf_box[1],
        width=pdf_box[2] - pdf_box[0],
        height=pdf_box[3] - pdf_box[1],
    )
    stamp_png = tmp_path / f"visual_aspect_{rotation}.png"
    stamp_image = Image.new("RGB", (200, 40), (255, 0, 0))
    for y in range(20, 40):
        for x in range(200):
            stamp_image.putpixel((x, y), (0, 0, 255))
    stamp_image.save(stamp_png)
    output_path = tmp_path / f"visual_aspect_out_{rotation}.pdf"

    _apply_incremental_test_stamp(
        input_path,
        output_path,
        [stamp_position],
        stamp_image,
    )

    with fitz.open(output_path) as output_doc:
        pixmap = output_doc[0].get_pixmap(alpha=False)

    red_pixels: list[tuple[int, int]] = []
    blue_pixels: list[tuple[int, int]] = []
    for y in range(pixmap.height):
        row = y * pixmap.stride
        for x in range(pixmap.width):
            offset = row + x * pixmap.n
            red, green, blue = pixmap.samples[offset : offset + 3]
            if red > 200 and green < 80 and blue < 80:
                red_pixels.append((x, y))
            elif blue > 200 and red < 80 and green < 80:
                blue_pixels.append((x, y))

    assert red_pixels and blue_pixels
    fx0, fy0, fx1, fy1 = field_rect
    offset_x, offset_y, fitted_w, fitted_h = fit_stamp_in_box(200, 40, 100, 50)
    image_y0 = fy0 + offset_y
    image_y1 = image_y0 + fitted_h
    expected_red = (fx0 + offset_x, image_y0, fx0 + offset_x + fitted_w, (image_y0 + image_y1) / 2)
    expected_blue = (
        fx0 + offset_x,
        (image_y0 + image_y1) / 2,
        fx0 + offset_x + fitted_w,
        image_y1,
    )
    for pixels, expected in ((red_pixels, expected_red), (blue_pixels, expected_blue)):
        bbox = (
            min(x for x, _ in pixels),
            min(y for _, y in pixels),
            max(x for x, _ in pixels) + 1,
            max(y for _, y in pixels) + 1,
        )
        for actual, expected_value in zip(bbox, expected, strict=True):
            assert abs(actual - expected_value) <= 3.0
