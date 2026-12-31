"""Unit tests for pure PDF page geometry helpers."""

import io

import fitz
import pytest
from PIL import Image

from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    PageLayout,
    canvas_to_display_point,
    clamp_custom_position,
    display_rect_to_pdf_box,
    display_to_canvas_rect,
    fit_page_in_canvas,
    fit_stamp_in_box,
    pdf_box_to_display_rect,
    pdf_box_to_fitz_rect,
    resolve_custom_display_rect,
)

CROPBOX = fitz.Rect(50, 100, 350, 500)


@pytest.mark.parametrize(
    ("x", "y"),
    [
        (float("nan"), 0.5),
        (0.5, float("nan")),
        (float("inf"), 0.5),
        (0.5, float("-inf")),
        (-0.01, 0.5),
        (0.5, 1.01),
    ],
)
def test_custom_position_rejects_nan_and_out_of_range(x: float, y: float) -> None:
    with pytest.raises(ValueError):
        CustomPosition(x, y)


def test_resolve_custom_rect_clamps_to_edges() -> None:
    top_left = resolve_custom_display_rect(CustomPosition(0.0, 0.0), 300, 400, 100, 50)
    bottom_right = resolve_custom_display_rect(CustomPosition(1.0, 1.0), 300, 400, 100, 50)

    assert top_left == pytest.approx((0.0, 0.0, 100.0, 50.0))
    assert bottom_right == pytest.approx((200.0, 350.0, 300.0, 400.0))


def test_resolve_custom_rect_scales_oversized_stamp_uniformly() -> None:
    rect = resolve_custom_display_rect(CustomPosition(0.5, 0.5), 200, 100, 400, 100)

    assert rect == pytest.approx((0.0, 25.0, 200.0, 75.0))


def test_resolve_custom_rect_rejects_invalid_dimensions() -> None:
    position = CustomPosition(0.5, 0.5)
    with pytest.raises(ValueError):
        resolve_custom_display_rect(position, 0, 100, 50, 50)
    with pytest.raises(ValueError):
        resolve_custom_display_rect(position, 100, 100, float("nan"), 50)


def test_clamp_custom_position_returns_actual_clamped_center() -> None:
    clamped = clamp_custom_position(CustomPosition(0.0, 0.0), 300, 400, 100, 50)

    assert clamped.x == pytest.approx(50.0 / 300.0)
    assert clamped.y == pytest.approx(25.0 / 400.0)


def _page_with_cropbox_and_rotation(rotation: int) -> fitz.Page:
    doc = fitz.open()
    page = doc.new_page(width=400, height=600)
    page.set_cropbox(CROPBOX)
    page.set_rotation(rotation)
    return page


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_display_pdf_box_round_trip(rotation: int) -> None:
    page = _page_with_cropbox_and_rotation(rotation)
    width, height = page.rect.width, page.rect.height
    rects = [
        (width / 2 - 50, height / 2 - 30, width / 2 + 50, height / 2 + 30),
        (10, 15, 70, 55),
        (width - 90, height - 80, width - 15, height - 10),
    ]

    for rect in rects:
        pdf_box = display_rect_to_pdf_box(page, rect)
        display_back = pdf_box_to_display_rect(page, pdf_box)
        assert display_back == pytest.approx(rect, abs=1e-4)


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_center_maps_to_cropbox_center_in_pdf_space(rotation: int) -> None:
    page = _page_with_cropbox_and_rotation(rotation)
    cx, cy = page.rect.width / 2, page.rect.height / 2

    pdf_box = display_rect_to_pdf_box(page, (cx, cy, cx, cy))

    assert (pdf_box[0] + pdf_box[2]) / 2 == pytest.approx(200.0, abs=1e-4)
    assert (pdf_box[1] + pdf_box[3]) / 2 == pytest.approx(300.0, abs=1e-4)


def _red_png_bytes() -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", (20, 20), (255, 0, 0)).save(buffer, format="PNG")
    return buffer.getvalue()


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_pdf_box_to_fitz_rect_inserts_at_display_position(rotation: int) -> None:
    page = _page_with_cropbox_and_rotation(rotation)
    display_rect = (40.0, 30.0, 140.0, 80.0)
    pdf_box = display_rect_to_pdf_box(page, display_rect)
    fitz_rect = pdf_box_to_fitz_rect(page, pdf_box)

    assert isinstance(fitz_rect, fitz.Rect)
    page.insert_image(fitz_rect, stream=_red_png_bytes(), keep_proportion=False)

    pixmap = page.get_pixmap(alpha=False)
    xs: list[int] = []
    ys: list[int] = []
    for y in range(pixmap.height):
        row = y * pixmap.stride
        for x in range(pixmap.width):
            offset = row + x * pixmap.n
            red, green, blue = pixmap.samples[offset : offset + 3]
            if red > 200 and green < 80 and blue < 80:
                xs.append(x)
                ys.append(y)

    assert xs and ys
    bbox = (min(xs), min(ys), max(xs) + 1, max(ys) + 1)
    for actual, expected in zip(bbox, display_rect, strict=True):
        assert abs(actual - expected) <= 3.0


def test_fit_page_in_canvas_centers_and_preserves_aspect() -> None:
    layout = fit_page_in_canvas(200, 100, 400, 400, padding=20)

    assert layout == PageLayout(
        scale=pytest.approx(1.8),
        offset_x=pytest.approx(20.0),
        offset_y=pytest.approx(110.0),
        page_width=200,
        page_height=100,
        canvas_width=400,
        canvas_height=400,
    )


def test_canvas_to_display_point_returns_none_in_padding() -> None:
    layout = fit_page_in_canvas(100, 100, 300, 200)

    assert canvas_to_display_point(layout, 10, 100) is None
    assert canvas_to_display_point(layout, 260, 100) is None
    assert canvas_to_display_point(layout, 150, 205) is None
    point = canvas_to_display_point(layout, 100, 50)
    assert point is not None
    assert point == pytest.approx((25.0, 25.0))


def test_display_to_canvas_rect_scales() -> None:
    layout = fit_page_in_canvas(100, 200, 300, 300)

    assert display_to_canvas_rect(layout, (10, 20, 30, 60)) == pytest.approx(
        (90.0, 30.0, 120.0, 90.0)
    )


def test_fit_stamp_in_box_is_contain_bottom_left() -> None:
    assert fit_stamp_in_box(600, 120, 300, 200) == pytest.approx((0.0, 140.0, 300.0, 60.0))
    assert fit_stamp_in_box(100, 400, 300, 200) == pytest.approx((0.0, 0.0, 50.0, 200.0))
