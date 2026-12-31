"""Integration tests for custom-position dry-run parity."""

from __future__ import annotations

from pathlib import Path

import fitz
import pytest
from PIL import Image

from pdfsigner.core.mock.mock_batch import MockBatchManager
from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    fit_stamp_in_box,
    resolve_custom_display_rect,
)
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signature import load_template
from pdfsigner.core.signature.template_renderer import _mm_to_px, render_template_image
from pdfsigner.core.signer.pdf_signer import SignatureAppearance

MM_TO_PT = 72 / 25.4


def _create_blank_pdf(path: Path, width: float, height: float) -> Path:
    doc = fitz.open()
    doc.new_page(width=width, height=height)
    doc.save(str(path))
    doc.close()
    return path


def _non_white_bbox(pixmap: fitz.Pixmap) -> tuple[int, int, int, int]:
    image = Image.frombytes("RGB", (pixmap.width, pixmap.height), pixmap.samples)
    pixels = image.load()
    xs: list[int] = []
    ys: list[int] = []
    for y in range(pixmap.height):
        for x in range(pixmap.width):
            r, g, b = pixels[x, y]
            if r < 245 or g < 245 or b < 245:
                xs.append(x)
                ys.append(y)
    assert xs and ys, "Expected rendered stamp pixels"
    return (min(xs), min(ys), max(xs) + 1, max(ys) + 1)


@pytest.mark.parametrize("rotation", [90, 180, 270])
def test_mock_batch_custom_position_lands_on_display_rect_rotated_cropbox(
    tmp_path: Path, rotation: int
):
    pdf_path = tmp_path / f"rotated_{rotation}.pdf"
    doc = fitz.open()
    page = doc.new_page(width=400, height=600)
    page.set_cropbox(fitz.Rect(50, 100, 350, 500))
    page.set_rotation(rotation)
    doc.save(str(pdf_path))
    doc.close()

    stamp_width_pt = 100.0
    stamp_height_pt = 50.0
    position = CustomPosition(0.35, 0.6)
    with fitz.open(str(pdf_path)) as source:
        source_page = source[0]
        field_rect = resolve_custom_display_rect(
            position,
            source_page.rect.width,
            source_page.rect.height,
            stamp_width_pt,
            stamp_height_pt,
        )
    fx0, fy0, fx1, fy1 = field_rect
    x_off, y_off, img_w, img_h = fit_stamp_in_box(380, 130, fx1 - fx0, fy1 - fy0)
    expected_display_rect = (
        fx0 + x_off,
        fy0 + y_off,
        fx0 + x_off + img_w,
        fy0 + y_off + img_h,
    )

    appearance = SignatureAppearance(
        visible=True,
        page="last",
        width_mm=stamp_width_pt / MM_TO_PT,
        height_mm=stamp_height_pt / MM_TO_PT,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
    )
    result = MockBatchManager().sign_batch(
        pdf_files=[pdf_path],
        appearance=appearance,
        delay=0,
    )

    assert result.all_successful
    output_path = result.results[0].output_path
    assert output_path is not None and output_path.exists()
    with fitz.open(str(output_path)) as output_doc:
        output_page = output_doc[0]
        pixmap = output_page.get_pixmap(alpha=False)
        actual_bbox = _non_white_bbox(pixmap)

    for actual, expected in zip(actual_bbox, expected_display_rect, strict=True):
        assert actual == pytest.approx(expected, abs=3.0)


def test_mock_batch_template_and_custom_position_dryrun_parity(tmp_path: Path):
    pdf_path = _create_blank_pdf(tmp_path / "template_custom.pdf", 595, 842)
    template = load_template("minimal")
    assert template is not None
    position = CustomPosition(0.25, 0.75)
    appearance = SignatureAppearance(
        visible=True,
        page="last",
        width_mm=template.width_mm,
        height_mm=template.height_mm,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
    )

    result = MockBatchManager().sign_batch(
        pdf_files=[pdf_path],
        appearance=appearance,
        template_override="minimal",
        delay=0,
    )

    assert result.all_successful
    output_path = result.results[0].output_path
    assert output_path is not None and output_path.exists()
    with fitz.open(str(output_path)) as output_doc:
        page = output_doc[0]
        images = page.get_images(full=True)
        assert images
        xref = images[0][0]
        rect = page.get_image_rects(xref)[0]
        info = output_doc.extract_image(xref)
        page_rect = page.rect

    assert (rect.x0 + rect.x1) / 2 / page_rect.width == pytest.approx(0.25, abs=1e-3)
    assert (rect.y0 + rect.y1) / 2 / page_rect.height == pytest.approx(0.75, abs=1e-3)
    assert rect.width == pytest.approx(template.width_mm * MM_TO_PT, abs=0.2)
    assert rect.height == pytest.approx(template.height_mm * MM_TO_PT, abs=0.2)
    rendered = render_template_image(
        template,
        variables={"signer_name": "John Smith (DEMO)", "org": "Acme Corp (DEMO)"},
    )
    assert (info["width"], info["height"]) == (
        _mm_to_px(template.width_mm),
        _mm_to_px(template.height_mm),
    )
    assert rendered.size == (info["width"], info["height"])


def test_mock_batch_custom_position_respects_page_selection(tmp_path: Path):
    pdf_path = tmp_path / "three_pages.pdf"
    doc = fitz.open()
    for _ in range(3):
        doc.new_page(width=595, height=842)
    doc.save(str(pdf_path))
    doc.close()

    appearance = SignatureAppearance(
        visible=True,
        page="1,3",
        position_preference=PositionPreference.CUSTOM,
        custom_position=CustomPosition(0.5, 0.5),
    )
    result = MockBatchManager().sign_batch(
        pdf_files=[pdf_path],
        appearance=appearance,
        delay=0,
    )

    assert result.all_successful
    with fitz.open(str(result.results[0].output_path)) as output_doc:
        image_counts = [len(page.get_images()) for page in output_doc]
    assert image_counts == [1, 0, 1]
