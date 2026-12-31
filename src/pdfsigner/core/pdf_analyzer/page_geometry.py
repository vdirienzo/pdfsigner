"""Pure page geometry helpers for custom visible-signature placement.

Displayed page space is the rotated CropBox with its origin at the top-left,
x increasing right and y increasing down, measured in PDF points. PDF boxes
use default user space with the origin at the bottom-left and y increasing up.
"""

from __future__ import annotations

import math
from dataclasses import dataclass

import fitz


@dataclass(frozen=True)
class CustomPosition:
    """Normalized center of a visible signature in displayed page space."""

    x: float
    y: float

    def __post_init__(self) -> None:
        if not (math.isfinite(self.x) and math.isfinite(self.y)):
            raise ValueError("CustomPosition coordinates must be finite")
        if not (0.0 <= self.x <= 1.0 and 0.0 <= self.y <= 1.0):
            raise ValueError("CustomPosition coordinates must be within [0, 1]")


@dataclass(frozen=True)
class PageLayout:
    """Mapping between displayed page space and a preview canvas."""

    scale: float
    offset_x: float
    offset_y: float
    page_width: float
    page_height: float
    canvas_width: float
    canvas_height: float


def _require_positive_finite(name: str, value: float) -> float:
    numeric = float(value)
    if not math.isfinite(numeric) or numeric <= 0.0:
        raise ValueError(f"{name} must be positive and finite")
    return numeric


def _require_non_negative_finite(name: str, value: float) -> float:
    numeric = float(value)
    if not math.isfinite(numeric) or numeric < 0.0:
        raise ValueError(f"{name} must be non-negative and finite")
    return numeric


def resolve_custom_display_rect(
    position: CustomPosition,
    page_width: float,
    page_height: float,
    stamp_width: float,
    stamp_height: float,
) -> tuple[float, float, float, float]:
    """Return the displayed-page rectangle ``(x0, y0, x1, y1)`` for a stamp.

    Oversized stamps are scaled down uniformly to fit the page, and the
    resulting rectangle is clamped fully inside the page.
    """
    if not isinstance(position, CustomPosition):
        raise TypeError("position must be a CustomPosition")
    pw = _require_positive_finite("page_width", page_width)
    ph = _require_positive_finite("page_height", page_height)
    sw = _require_positive_finite("stamp_width", stamp_width)
    sh = _require_positive_finite("stamp_height", stamp_height)

    scale = min(1.0, pw / sw, ph / sh)
    width = sw * scale
    height = sh * scale
    x0 = position.x * pw - width / 2.0
    y0 = position.y * ph - height / 2.0
    max_x0 = max(0.0, pw - width)
    max_y0 = max(0.0, ph - height)
    x0 = min(max(x0, 0.0), max_x0)
    y0 = min(max(y0, 0.0), max_y0)
    return (x0, y0, x0 + width, y0 + height)


def clamp_custom_position(
    position: CustomPosition,
    page_width: float,
    page_height: float,
    stamp_width: float,
    stamp_height: float,
) -> CustomPosition:
    """Return the normalized center actually used after clamping/scaling."""
    pw = _require_positive_finite("page_width", page_width)
    ph = _require_positive_finite("page_height", page_height)
    x0, y0, x1, y1 = resolve_custom_display_rect(position, pw, ph, stamp_width, stamp_height)
    return CustomPosition(
        ((x0 + x1) / 2.0) / pw,
        ((y0 + y1) / 2.0) / ph,
    )


def _crop_pdf_origin(page: fitz.Page) -> tuple[float, float]:
    """Return the PDF coordinates of the unrotated CropBox top-left corner.

    ``page.cropbox`` is expressed top-down from the top of the MediaBox, while
    ``page.mediabox.y1`` is the top edge in PDF user space.
    """
    crop = page.cropbox
    media = page.mediabox
    return (float(crop.x0), float(media.y1 - crop.y0))


def _normalized_corners(
    x0: float, y0: float, x1: float, y1: float
) -> tuple[float, float, float, float]:
    return (min(x0, x1), min(y0, y1), max(x0, x1), max(y0, y1))


def display_rect_to_pdf_box(
    page: fitz.Page, rect: tuple[float, float, float, float]
) -> tuple[float, float, float, float]:
    """Convert a displayed-page rectangle to a PDF user-space box."""
    rx0, ry0, rx1, ry1 = rect
    if rx0 > rx1:
        rx0, rx1 = rx1, rx0
    if ry0 > ry1:
        ry0, ry1 = ry1, ry0

    p0 = fitz.Point(rx0, ry0) * page.derotation_matrix
    p1 = fitz.Point(rx1, ry1) * page.derotation_matrix
    u0, u1 = sorted((p0.x, p1.x))
    v0, v1 = sorted((p0.y, p1.y))
    crop_left, crop_top = _crop_pdf_origin(page)

    # In unrotated crop-relative space v increases downward, so it maps to
    # decreasing PDF y coordinates.
    return (
        crop_left + u0,
        crop_top - v1,
        crop_left + u1,
        crop_top - v0,
    )


def pdf_box_to_display_rect(
    page: fitz.Page, box: tuple[float, float, float, float]
) -> tuple[float, float, float, float]:
    """Convert a PDF user-space box to a displayed-page rectangle."""
    bx0, by0, bx1, by1 = box
    if bx0 > bx1:
        bx0, bx1 = bx1, bx0
    if by0 > by1:
        by0, by1 = by1, by0

    crop_left, crop_top = _crop_pdf_origin(page)
    u0 = bx0 - crop_left
    u1 = bx1 - crop_left
    v_top = crop_top - by1
    v_bottom = crop_top - by0

    p0 = fitz.Point(u0, v_top) * page.rotation_matrix
    p1 = fitz.Point(u1, v_bottom) * page.rotation_matrix
    return _normalized_corners(p0.x, p0.y, p1.x, p1.y)


def pdf_box_to_fitz_rect(page: fitz.Page, box: tuple[float, float, float, float]) -> fitz.Rect:
    """Return the rectangle accepted by ``page.insert_image`` for a PDF box.

    PyMuPDF converts the rect passed to ``insert_image`` into PDF space
    through the inverse of ``page.transformation_matrix``. On rotated pages
    with a non-zero CropBox origin that matrix differs from the display
    transform, so the insertion rectangle must be built in that exact space.
    """
    transformed = fitz.Rect(box) * page.transformation_matrix
    return fitz.Rect(
        min(transformed.x0, transformed.x1),
        min(transformed.y0, transformed.y1),
        max(transformed.x0, transformed.x1),
        max(transformed.y0, transformed.y1),
    )


def fit_page_in_canvas(
    page_width: float,
    page_height: float,
    canvas_width: float,
    canvas_height: float,
    padding: float = 0.0,
) -> PageLayout:
    """Fit a page into a canvas preserving aspect ratio, centered."""
    pw = _require_positive_finite("page_width", page_width)
    ph = _require_positive_finite("page_height", page_height)
    cw = _require_positive_finite("canvas_width", canvas_width)
    ch = _require_positive_finite("canvas_height", canvas_height)
    pad = _require_non_negative_finite("padding", padding)

    available_width = cw - 2.0 * pad
    available_height = ch - 2.0 * pad
    if available_width <= 0.0 or available_height <= 0.0:
        raise ValueError("padding leaves no drawable canvas area")

    scale = min(available_width / pw, available_height / ph)
    displayed_width = pw * scale
    displayed_height = ph * scale
    return PageLayout(
        scale=scale,
        offset_x=(cw - displayed_width) / 2.0,
        offset_y=(ch - displayed_height) / 2.0,
        page_width=pw,
        page_height=ph,
        canvas_width=cw,
        canvas_height=ch,
    )


def canvas_to_display_point(layout: PageLayout, x: float, y: float) -> tuple[float, float] | None:
    """Map a canvas point to displayed page space, or ``None`` in padding."""
    if layout.scale <= 0.0:
        raise ValueError("layout scale must be positive")
    displayed_width = layout.page_width * layout.scale
    displayed_height = layout.page_height * layout.scale
    if (
        x < layout.offset_x
        or x > layout.offset_x + displayed_width
        or y < layout.offset_y
        or y > layout.offset_y + displayed_height
    ):
        return None
    return (
        (x - layout.offset_x) / layout.scale,
        (y - layout.offset_y) / layout.scale,
    )


def display_to_canvas_rect(
    layout: PageLayout, rect: tuple[float, float, float, float]
) -> tuple[float, float, float, float]:
    """Map a displayed-page rectangle to canvas coordinates."""
    if layout.scale <= 0.0:
        raise ValueError("layout scale must be positive")
    x0, y0, x1, y1 = rect
    return (
        layout.offset_x + x0 * layout.scale,
        layout.offset_y + y0 * layout.scale,
        layout.offset_x + x1 * layout.scale,
        layout.offset_y + y1 * layout.scale,
    )


def fit_stamp_in_box(
    image_width: float,
    image_height: float,
    box_width: float,
    box_height: float,
) -> tuple[float, float, float, float]:
    """Contain an image in a box, anchored bottom-left in display coordinates.

    Returns ``(x, y, width, height)`` relative to the box's top-left corner.
    """
    iw = _require_positive_finite("image_width", image_width)
    ih = _require_positive_finite("image_height", image_height)
    bw = _require_positive_finite("box_width", box_width)
    bh = _require_positive_finite("box_height", box_height)

    scale = min(bw / iw, bh / ih)
    width = iw * scale
    height = ih * scale
    y = max(0.0, bh - height)
    return (0.0, y, width, height)
