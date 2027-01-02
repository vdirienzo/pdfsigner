"""Unit tests for multilingual label anchoring and new-field placement fallback."""

from __future__ import annotations

import io
from pathlib import Path

import fitz
import pytest
from PIL import Image

from pdfsigner.core.pdf_analyzer.label_anchor import (
    LABEL_LEXICON,
    find_label_anchor,
    find_new_field_placement,
    normalize_label_text,
    resolve_page_indices,
)
from pdfsigner.core.pdf_analyzer.page_geometry import pdf_box_to_display_rect

DEJAVU_FONT = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")


def _png_bytes() -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", (40, 40), (180, 40, 40)).save(buffer, format="PNG")
    return buffer.getvalue()


def _insert_text(page: fitz.Page, point: tuple[float, float], text: str) -> None:
    if any(ord(char) > 127 for char in text):
        if not DEJAVU_FONT.exists():
            pytest.skip("DejaVuSans font is required for non-Latin label tests")
        page.insert_text(point, text, fontsize=12, fontname="dejavu", fontfile=str(DEJAVU_FONT))
    else:
        page.insert_text(point, text, fontsize=12)


def _make_text_pdf(
    path: Path,
    *,
    labels: list[tuple[int, tuple[float, float], str]] | None = None,
    pages: int = 1,
    width: float = 612,
    height: float = 792,
    rotation: int = 0,
    cropbox: tuple[float, float, float, float] | None = None,
) -> Path:
    doc = fitz.open()
    for _index in range(pages):
        page = doc.new_page(width=width, height=height)
        if cropbox is not None:
            page.set_cropbox(fitz.Rect(cropbox))
        if rotation:
            page.set_rotation(rotation)
    for page_index, point, text in labels or []:
        _insert_text(doc[page_index], point, text)
    doc.save(str(path))
    doc.close()
    return path


def _label_display_rect(path: Path, page_index: int = 0) -> tuple[float, float, float, float]:
    with fitz.open(str(path)) as doc:
        page = doc[page_index]
        words = page.get_text("words")
        assert words
        matrix = page.rotation_matrix
        rects = []
        for raw in words:
            p0 = fitz.Point(raw[0], raw[1]) * matrix
            p1 = fitz.Point(raw[2], raw[3]) * matrix
            rects.append((min(p0.x, p1.x), min(p0.y, p1.y), max(p0.x, p1.x), max(p0.y, p1.y)))
        return (
            min(rect[0] for rect in rects),
            min(rect[1] for rect in rects),
            max(rect[2] for rect in rects),
            max(rect[3] for rect in rects),
        )


def _overlaps(
    first: tuple[float, float, float, float],
    second: tuple[float, float, float, float],
) -> bool:
    return not (
        first[2] <= second[0]
        or first[0] >= second[2]
        or first[3] <= second[1]
        or first[1] >= second[3]
    )


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("  FÏRMÁ: ", "firma"),
        ("Firmado por,", "firmado por"),
        ("FDO.", "fdo"),
        ("Unterschrift!", "unterschrift"),
        ("Assinatura:", "assinatura"),
        ("Assinado por;", "assinado por"),
        ("Signature", "signature"),
        ("Sign Here…", "sign here"),
        ("Подпись!", "подпись"),
        ("ＦＩＲＭＡ", "firma"),
        ("\u00a0Firma\u00a0", "firma"),
    ],
)
def test_normalize_label_text_handles_case_accents_nfkc_and_punctuation(
    raw: str, expected: str
) -> None:
    assert normalize_label_text(raw) == expected


def test_lexicon_contains_required_multilingual_labels() -> None:
    normalized = {normalize_label_text(entry) for entry in LABEL_LEXICON}
    assert {
        "firma",
        "firmado",
        "fdo",
        "firmado por",
        "unterschrift",
        "assinatura",
        "assinado por",
        "signature",
        "sign here",
        "подпись",
    }.issubset(normalized)


def test_label_anchor_prefers_right_of_label_and_avoids_label(tmp_path: Path) -> None:
    pdf = _make_text_pdf(tmp_path / "label.pdf", labels=[(0, (72, 200), "Firma:")])
    label_rect = _label_display_rect(pdf)

    result = find_label_anchor(pdf, width_pt=141, height_pt=56)

    assert result.page_index == 0
    assert result.matched_label and "Firma" in result.matched_label
    assert result.side == "right"
    assert result.has_text_layer is True
    assert result.rect is not None
    with fitz.open(str(pdf)) as doc:
        page = doc[0]
        display = pdf_box_to_display_rect(page, result.rect)
        assert display[0] == pytest.approx(label_rect[2] + 6.0, abs=0.5)
        assert display[1] == pytest.approx(label_rect[1], abs=0.5)
        assert display[0] >= 36 and display[2] <= page.rect.width - 36
        assert display[1] >= 36 and display[3] <= page.rect.height - 36
    assert not _overlaps(display, label_rect)


def test_label_anchor_prefers_below_when_right_overflows_margin(tmp_path: Path) -> None:
    pdf = _make_text_pdf(
        tmp_path / "near_edge.pdf",
        labels=[(0, (300, 150), "Firma:")],
        width=400,
        height=600,
    )
    label_rect = _label_display_rect(pdf)

    result = find_label_anchor(pdf, width_pt=100, height_pt=50)

    assert result.rect is not None
    assert result.side == "below"
    with fitz.open(str(pdf)) as doc:
        page = doc[0]
        display = pdf_box_to_display_rect(page, result.rect)
        assert display[1] == pytest.approx(label_rect[3] + 6.0, abs=0.5)
        assert display[0] >= 36 and display[2] <= page.rect.width - 36
        assert display[3] <= page.rect.height - 36
    assert not _overlaps(display, label_rect)


@pytest.mark.parametrize("barrier_kind", ["text", "image", "drawing"])
def test_label_anchor_avoids_text_image_and_drawing_boxes(
    tmp_path: Path, barrier_kind: str
) -> None:
    pdf = tmp_path / f"barrier_{barrier_kind}.pdf"
    doc = fitz.open()
    page = doc.new_page(width=612, height=792)
    _insert_text(page, (72, 200), "Firma:")
    if barrier_kind == "text":
        _insert_text(page, (160, 200), "Ocupado")
    elif barrier_kind == "image":
        page.insert_image(fitz.Rect(160, 183, 300, 205), stream=_png_bytes())
    else:
        page.draw_rect(fitz.Rect(160, 183, 300, 205))
    doc.save(str(pdf))
    doc.close()

    result = find_label_anchor(pdf, width_pt=141, height_pt=56)

    assert result.rect is not None
    assert result.side == "below"
    label_rect = _label_display_rect(pdf)
    with fitz.open(str(pdf)) as doc:
        page = doc[0]
        display = pdf_box_to_display_rect(page, result.rect)
        barrier = {
            "text": (160.0, 183.0, 300.0, 205.0),
            "image": (160.0, 183.0, 300.0, 205.0),
            "drawing": (160.0, 183.0, 300.0, 205.0),
        }[barrier_kind]
        assert not _overlaps(display, label_rect)
        # The barrier overlaps the right-of-label candidate; placement must
        # not intersect it either.
        assert not _overlaps(display, barrier)


@pytest.mark.parametrize(
    "label",
    [
        "Firma:",
        "Firmado por:",
        "Fdo.",
        "Unterschrift:",
        "Assinatura:",
        "Assinado por:",
        "Signature:",
        "Sign here:",
        "Подпись:",
    ],
)
def test_label_anchor_recognizes_multilingual_labels(tmp_path: Path, label: str) -> None:
    pdf = _make_text_pdf(tmp_path / "multilingual.pdf", labels=[(0, (72, 200), label)])

    result = find_label_anchor(pdf, width_pt=120, height_pt=50)

    assert result.page_index == 0
    assert result.rect is not None
    assert result.side in ("right", "below")
    assert result.matched_label is not None
    assert normalize_label_text(result.matched_label) == normalize_label_text(label)


def test_label_anchor_searches_requested_pages_with_last_default(tmp_path: Path) -> None:
    pdf = _make_text_pdf(
        tmp_path / "two_pages.pdf",
        labels=[(0, (72, 200), "Firma:"), (1, (72, 200), "Signature:")],
        pages=2,
    )

    default = find_label_anchor(pdf, width_pt=100, height_pt=40)
    first = find_label_anchor(pdf, width_pt=100, height_pt=40, page_spec="first")
    explicit = find_label_anchor(pdf, width_pt=100, height_pt=40, page_spec=1)
    all_pages = find_label_anchor(pdf, width_pt=100, height_pt=40, page_spec="all")

    assert default.page_index == 1
    assert normalize_label_text(default.matched_label or "") == "signature"
    assert first.page_index == 0
    assert normalize_label_text(first.matched_label or "") == "firma"
    assert explicit.page_index == 1
    assert all_pages.page_index == 0  # first requested page with a match


def test_resolve_page_indices_matches_signer_page_semantics() -> None:
    assert resolve_page_indices(3, "last") == [2]
    assert resolve_page_indices(3, "first") == [0]
    assert resolve_page_indices(3, "all") == [0, 1, 2]
    assert resolve_page_indices(3, 1) == [1]
    assert resolve_page_indices(3, "1,3") == [0, 2]
    assert resolve_page_indices(3, "1-2") == [0, 1]
    assert resolve_page_indices(0, "last") == []


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_label_anchor_converts_rotated_cropbox_coordinates_to_pdf_space(
    tmp_path: Path, rotation: int
) -> None:
    pdf = _make_text_pdf(
        tmp_path / f"rotated_{rotation}.pdf",
        labels=[(0, (100, 150), "Firma:")],
        width=400,
        height=600,
        rotation=rotation,
        cropbox=(50, 100, 350, 500),
    )
    label_rect = _label_display_rect(pdf)

    result = find_label_anchor(pdf, width_pt=100, height_pt=50)

    assert result.page_index == 0
    assert result.rect is not None
    with fitz.open(str(pdf)) as doc:
        page = doc[0]
        assert page.rotation == rotation
        display = pdf_box_to_display_rect(page, result.rect)
        width = display[2] - display[0]
        height = display[3] - display[1]
        assert width == pytest.approx(100.0, abs=0.5)
        assert height == pytest.approx(50.0, abs=0.5)
        assert display[0] >= 36 and display[2] <= page.rect.width - 36 + 0.01
        assert display[1] >= 36 and display[3] <= page.rect.height - 36 + 0.01
        assert not _overlaps(display, label_rect)
        if result.side == "right":
            assert display[0] >= label_rect[2] + 6.0 - 0.5
        else:
            assert display[1] >= label_rect[3] + 6.0 - 0.5


def test_image_only_pdf_falls_back_to_free_space_with_low_confidence_warning(
    tmp_path: Path,
) -> None:
    pdf = tmp_path / "image_only.pdf"
    doc = fitz.open()
    page = doc.new_page(width=612, height=792)
    page.insert_image(fitz.Rect(80, 80, 530, 300), stream=_png_bytes())
    page.draw_rect(fitz.Rect(80, 320, 530, 340))
    doc.save(str(pdf))
    doc.close()

    result = find_new_field_placement(pdf, width_pt=141, height_pt=56)

    assert result.source == "free_space"
    assert result.page_index == 0
    assert result.confidence == "low"
    assert result.matched_label is None
    joined = " ".join(result.warnings).lower()
    assert "text layer" in joined
    assert "low confidence" in joined
    assert "no ocr" in joined or "ocr" in joined
    assert result.rect[2] > result.rect[0]
    assert result.rect[3] > result.rect[1]


def test_blank_page_without_text_layer_falls_back_with_low_confidence(tmp_path: Path) -> None:
    pdf = _make_text_pdf(tmp_path / "blank.pdf")

    result = find_new_field_placement(pdf, width_pt=141, height_pt=56)

    assert result.source == "free_space"
    assert result.confidence == "low"
    assert any("low confidence" in warning.lower() for warning in result.warnings)


def test_text_layer_without_label_falls_back_to_free_space_with_warning(tmp_path: Path) -> None:
    pdf = _make_text_pdf(tmp_path / "no_label.pdf", labels=[(0, (72, 72), "Invoice 42")])

    result = find_new_field_placement(pdf, width_pt=141, height_pt=56)

    assert result.source == "free_space"
    assert result.confidence == "high"
    assert any("label" in warning.lower() for warning in result.warnings)
    assert any("free-space" in warning.lower() for warning in result.warnings)


def test_label_found_but_no_room_warns_and_falls_back(tmp_path: Path) -> None:
    pdf = _make_text_pdf(
        tmp_path / "crowded.pdf",
        labels=[(0, (60, 80), "Firma:")],
        width=300,
        height=300,
    )

    result = find_new_field_placement(pdf, width_pt=200, height_pt=230, margin=36)

    assert result.source == "free_space"
    joined = " ".join(result.warnings).lower()
    assert "room" in joined or "free-space" in joined
    assert result.rect[2] > result.rect[0]


@pytest.mark.parametrize("rotation", [90, 270])
def test_free_space_fallback_on_rotated_cropbox_page_stays_in_display_margins(
    tmp_path: Path, rotation: int
) -> None:
    pdf = tmp_path / f"image_rotated_{rotation}.pdf"
    doc_fitz = fitz.open()
    page = doc_fitz.new_page(width=400, height=600)
    page.set_cropbox(fitz.Rect(50, 100, 350, 500))
    page.insert_image(fitz.Rect(90, 120, 250, 220), stream=_png_bytes())
    page.set_rotation(rotation)
    doc_fitz.save(str(pdf))
    doc_fitz.close()

    result = find_new_field_placement(pdf, width_pt=100, height_pt=50)

    assert result.source == "free_space"
    assert result.confidence == "low"
    with fitz.open(str(pdf)) as doc:
        page = doc[0]
        display = pdf_box_to_display_rect(page, result.rect)
        assert display[2] - display[0] == pytest.approx(100.0, abs=0.5)
        assert display[3] - display[1] == pytest.approx(50.0, abs=0.5)
        assert display[0] >= 30.0 - 0.5
        assert display[1] >= 30.0 - 0.5
        assert display[2] <= page.rect.width - 30.0 + 0.5
        assert display[3] <= page.rect.height - 30.0 + 0.5


def test_crowded_page_warns_on_fallback_overlap(tmp_path: Path) -> None:
    pdf = _make_text_pdf(tmp_path / "full.pdf", labels=[(0, (72, 72), "No label here")])
    with fitz.open(str(pdf)) as doc:
        page = doc[0]
        page.draw_rect(fitz.Rect(0, 0, 612, 792), fill=(0.9, 0.9, 0.9))
        doc.save(str(tmp_path / "full_2.pdf"))
    crowded = tmp_path / "full_2.pdf"

    result = find_new_field_placement(crowded, width_pt=141, height_pt=56)

    assert result.source == "free_space"
    joined = " ".join(result.warnings).lower()
    assert "free space" in joined
    assert "overlap" in joined
