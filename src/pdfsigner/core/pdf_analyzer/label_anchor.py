"""Text-layer label anchoring for new visible signature fields.

Locates common multilingual signature labels in the PDF text layer using
PyMuPDF's ``get_text("words")`` (never OCR), places a visible signature to the
right of the label and then below it while staying inside page margins and
avoiding text, image and vector drawing boxes, and converts the resulting
rectangle from PyMuPDF's top-left display space to PDF user space with page
rotation and CropBox handling.

When no label can be anchored (including image-only/scanned PDFs with no text
layer), callers can fall back to the existing free-space position finder; the
high-level :func:`find_new_field_placement` helper does this and reports a
low-confidence warning for image-only documents.
"""

from __future__ import annotations

import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

import fitz
from loguru import logger

from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    display_rect_to_pdf_box,
    resolve_custom_display_rect,
)
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.pdf_security import PDFPasswordRequiredError
from pdfsigner.i18n import _

# Multilingual signature label lexicon (matched after normalization).
LABEL_LEXICON: tuple[str, ...] = (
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
)

DEFAULT_PAGE_MARGIN = 36.0
DEFAULT_LABEL_GAP = 6.0
DEFAULT_CONTENT_MARGIN = 2.0


def _strip_trailing_punctuation(text: str) -> str:
    while text and (
        unicodedata.category(text[-1]).startswith("P") or text[-1] in ".,;:!?…·'\"`“”‘’«»"
    ):
        text = text[:-1]
    return text


def normalize_label_text(text: str) -> str:
    """Normalize text for label matching.

    Applies NFKC, case folding, removes combining accents and strips trailing
    punctuation and surrounding whitespace.
    """
    if not isinstance(text, str):
        return ""
    normalized = unicodedata.normalize("NFKC", text).casefold()
    decomposed = unicodedata.normalize("NFD", normalized)
    without_accents = "".join(ch for ch in decomposed if unicodedata.category(ch) != "Mn")
    recomposed = unicodedata.normalize("NFC", without_accents)
    return _strip_trailing_punctuation(recomposed.strip()).strip()


_NORMALIZED_LEXICON: tuple[tuple[tuple[str, ...], str], ...] = tuple(
    sorted(
        (
            (tuple(normalize_label_text(entry).split()), entry)
            for entry in LABEL_LEXICON
            if normalize_label_text(entry)
        ),
        key=lambda item: (-len(item[0]), item[1]),
    )
)


@dataclass(frozen=True)
class LabelAnchorResult:
    """Result of searching pages for a signature label."""

    page_index: int | None
    rect: tuple[float, float, float, float] | None
    matched_label: str | None
    side: Literal["right", "below"] | None
    has_text_layer: bool
    searched_pages: tuple[int, ...]
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class NewFieldPlacement:
    """Resolved placement candidate for a new visible signature field."""

    page_index: int
    rect: tuple[float, float, float, float]
    source: Literal["label", "free_space"]
    confidence: Literal["high", "low"]
    matched_label: str | None
    warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class _Word:
    text: str
    normalized: str
    rect: tuple[float, float, float, float]
    block: int
    line: int
    index: int


def _parse_page_range(page_str: str, total_pages: int) -> list[int]:
    pages: set[int] = set()
    for part in page_str.replace(" ", "").split(","):
        if not part:
            continue
        if "-" in part:
            try:
                start_text, end_text = part.split("-", 1)
                start = int(start_text)
                end = int(end_text)
            except ValueError:
                continue
            low, high = sorted((start, end))
            for page in range(low, high + 1):
                if 1 <= page <= total_pages:
                    pages.add(page - 1)
        else:
            try:
                page = int(part)
            except ValueError:
                continue
            if 1 <= page <= total_pages:
                pages.add(page - 1)
    return sorted(pages)


def resolve_page_indices(total_pages: int, page_spec: int | str = "last") -> list[int]:
    """Resolve a signature page specification to 0-based page indices.

    Mirrors :func:`pdfsigner.core.signer.signature_field.get_pages_to_sign`
    semantics without importing the signer package.
    """
    if total_pages <= 0:
        return []
    if page_spec == "all":
        return list(range(total_pages))
    if page_spec == "last":
        return [total_pages - 1]
    if page_spec == "first":
        return [0]
    if isinstance(page_spec, int) and not isinstance(page_spec, bool):
        return [max(0, min(page_spec, total_pages - 1))]
    if isinstance(page_spec, str):
        parsed = _parse_page_range(page_spec, total_pages)
        if parsed:
            return parsed
    return [total_pages - 1]


def _open_document(pdf_path: Path, password: str | None) -> fitz.Document:
    doc = fitz.open(str(pdf_path))
    try:
        if getattr(doc, "needs_pass", False) and not doc.authenticate(password or ""):
            raise PDFPasswordRequiredError(pdf_path.name)
    except Exception:
        doc.close()
        raise
    return doc


def _transform_rect(
    rect: tuple[float, float, float, float], matrix: fitz.Matrix
) -> tuple[float, float, float, float]:
    p0 = fitz.Point(rect[0], rect[1]) * matrix
    p1 = fitz.Point(rect[2], rect[3]) * matrix
    return (
        min(p0.x, p1.x),
        min(p0.y, p1.y),
        max(p0.x, p1.x),
        max(p0.y, p1.y),
    )


def _word_display_rect(word: tuple, matrix: fitz.Matrix) -> tuple[float, float, float, float]:
    return _transform_rect((float(word[0]), float(word[1]), float(word[2]), float(word[3])), matrix)


def _page_words(page: fitz.Page) -> list[_Word]:
    matrix = page.rotation_matrix
    raw_words = page.get_text("words")
    words: list[_Word] = []
    for raw in raw_words:
        if len(raw) < 8:
            continue
        text = str(raw[4])
        normalized = normalize_label_text(text)
        if not normalized:
            continue
        words.append(
            _Word(
                text=text,
                normalized=normalized,
                rect=_word_display_rect(raw, matrix),
                block=int(raw[5]),
                line=int(raw[6]),
                index=int(raw[7]),
            )
        )
    return words


def _avoidance_boxes(
    page: fitz.Page, words: list[_Word]
) -> list[tuple[float, float, float, float]]:
    boxes = [word.rect for word in words]
    matrix = page.rotation_matrix
    try:
        for info in page.get_image_info():
            bbox = info.get("bbox")
            if bbox and len(bbox) == 4:
                boxes.append(
                    _transform_rect(
                        (
                            float(bbox[0]),
                            float(bbox[1]),
                            float(bbox[2]),
                            float(bbox[3]),
                        ),
                        matrix,
                    )
                )
    except Exception as exc:
        logger.debug(f"Could not extract image boxes for anchoring: {exc}")
    try:
        for drawing in page.get_drawings():
            rect = drawing.get("rect")
            if rect is None:
                continue
            boxes.append(
                _transform_rect(
                    (float(rect.x0), float(rect.y0), float(rect.x1), float(rect.y1)),
                    matrix,
                )
            )
    except Exception as exc:
        logger.debug(f"Could not extract drawing boxes for anchoring: {exc}")
    return boxes


def _intersects_strict(
    first: tuple[float, float, float, float],
    second: tuple[float, float, float, float],
) -> bool:
    return not (
        first[2] <= second[0]
        or first[0] >= second[2]
        or first[3] <= second[1]
        or first[1] >= second[3]
    )


def _expand_rect(
    rect: tuple[float, float, float, float], margin: float
) -> tuple[float, float, float, float]:
    if margin <= 0:
        return rect
    return (rect[0] - margin, rect[1] - margin, rect[2] + margin, rect[3] + margin)


def _line_matches(
    words: list[_Word],
) -> list[tuple[str, tuple[float, float, float, float]]]:
    """Return ``(matched_text, display_rect)`` candidates in reading order."""
    lines: dict[tuple[int, int], list[_Word]] = {}
    for word in words:
        lines.setdefault((word.block, word.line), []).append(word)
    matches: list[tuple[str, tuple[float, float, float, float]]] = []
    for key in sorted(lines):
        line_words = sorted(lines[key], key=lambda item: item.index)
        tokens = [word.normalized for word in line_words]
        position = 0
        while position < len(tokens):
            matched_length = 0
            for phrase_tokens, _phrase in _NORMALIZED_LEXICON:
                length = len(phrase_tokens)
                if position + length > len(tokens):
                    continue
                if tuple(tokens[position : position + length]) == phrase_tokens:
                    matched_length = length
                    break
            if matched_length:
                matched_words = line_words[position : position + matched_length]
                rect = (
                    min(word.rect[0] for word in matched_words),
                    min(word.rect[1] for word in matched_words),
                    max(word.rect[2] for word in matched_words),
                    max(word.rect[3] for word in matched_words),
                )
                label_text = " ".join(word.text for word in matched_words)
                matches.append((label_text, rect))
                position += matched_length
            else:
                position += 1
    return matches


def _candidate_inside_margins(
    rect: tuple[float, float, float, float],
    page_width: float,
    page_height: float,
    margin: float,
) -> bool:
    return (
        rect[0] >= margin
        and rect[1] >= margin
        and rect[2] <= page_width - margin
        and rect[3] <= page_height - margin
    )


def _candidate_is_clear(
    candidate: tuple[float, float, float, float],
    boxes: list[tuple[float, float, float, float]],
    content_margin: float,
) -> bool:
    check = _expand_rect(candidate, content_margin)
    return not any(_intersects_strict(check, box) for box in boxes)


def _label_candidate(
    label_rect: tuple[float, float, float, float],
    side: Literal["right", "below"],
    width_pt: float,
    height_pt: float,
    page_width: float,
    page_height: float,
    margin: float,
    gap: float,
) -> tuple[float, float, float, float]:
    max_x0 = page_width - margin - width_pt
    max_y0 = page_height - margin - height_pt
    if side == "right":
        x0 = label_rect[2] + gap
        y0 = min(max(label_rect[1], margin), max(margin, max_y0))
    else:
        x0 = min(max(label_rect[0], margin), max(margin, max_x0))
        y0 = label_rect[3] + gap
    return (x0, y0, x0 + width_pt, y0 + height_pt)


def _search_page_for_label(
    page: fitz.Page,
    width_pt: float,
    height_pt: float,
    *,
    margin: float,
    gap: float,
    content_margin: float,
) -> tuple[
    tuple[str, tuple[float, float, float, float], Literal["right", "below"]] | None,
    bool,
    bool,
]:
    """Return ``(anchor, has_text_layer, had_label_match)`` for one page.

    The anchor carries the matched label text, the accepted display-space
    candidate rectangle and the chosen side.
    """
    words = _page_words(page)
    if not words:
        return None, False, False
    boxes = _avoidance_boxes(page, words)
    matches = _line_matches(words)
    if not matches:
        return None, True, False
    page_width = float(page.rect.width)
    page_height = float(page.rect.height)
    for label_text, label_rect in matches:
        for side in ("right", "below"):
            candidate = _label_candidate(
                label_rect,
                side,
                width_pt,
                height_pt,
                page_width,
                page_height,
                margin,
                gap,
            )
            if not _candidate_inside_margins(candidate, page_width, page_height, margin):
                continue
            if not _candidate_is_clear(candidate, boxes, content_margin):
                continue
            return (label_text, candidate, side), True, True
    return None, True, True


def find_label_anchor(
    pdf_path: Path | str,
    *,
    width_pt: float,
    height_pt: float,
    page_spec: int | str = "last",
    password: str | None = None,
    margin: float = DEFAULT_PAGE_MARGIN,
    gap: float = DEFAULT_LABEL_GAP,
    content_margin: float = DEFAULT_CONTENT_MARGIN,
) -> LabelAnchorResult:
    """Locate a visible signature placement next to a multilingual label.

    Searches the requested page(s) (default: last page) using only the PDF text
    layer (``get_text("words")``). Returns the placement box in PDF user space
    (already converted from top-left display coordinates with rotation and
    CropBox handling). Never performs OCR.
    """
    path = Path(pdf_path)
    if width_pt <= 0 or height_pt <= 0:
        raise ValueError("Signature dimensions must be positive")
    doc = _open_document(path, password)
    try:
        total_pages = len(doc)
        searched = tuple(resolve_page_indices(total_pages, page_spec))
        if not searched:
            raise ValueError("No pages available to search")
        has_text_layer = False
        had_label_match = False
        for page_index in searched:
            page = doc[page_index]
            anchor, page_has_text, page_had_match = _search_page_for_label(
                page,
                width_pt,
                height_pt,
                margin=margin,
                gap=gap,
                content_margin=content_margin,
            )
            has_text_layer = has_text_layer or page_has_text
            had_label_match = had_label_match or page_had_match
            if anchor is None:
                continue
            label_text, candidate, side = anchor
            pdf_box = display_rect_to_pdf_box(page, candidate)
            return LabelAnchorResult(
                page_index=page_index,
                rect=pdf_box,
                matched_label=label_text,
                side=side,
                has_text_layer=True,
                searched_pages=searched,
                warnings=(),
            )
        warnings: list[str] = []
        if not has_text_layer:
            warnings.append(
                _(
                    "No text layer detected (image-only or scanned PDF); "
                    "using free-space placement with low confidence (no OCR)"
                )
            )
        elif had_label_match:
            warnings.append(
                _("Signature label found but no room nearby; using free-space placement")
            )
        else:
            warnings.append(_("Signature label not found; using free-space placement"))
        return LabelAnchorResult(
            page_index=None,
            rect=None,
            matched_label=None,
            side=None,
            has_text_layer=has_text_layer,
            searched_pages=searched,
            warnings=tuple(warnings),
        )
    finally:
        doc.close()


_FREE_SPACE_GRID_SIZE = 20
_FREE_SPACE_CONTENT_MARGIN = 10.0


def _free_space_display_rect(
    page: fitz.Page,
    boxes: list[tuple[float, float, float, float]],
    width_pt: float,
    height_pt: float,
    preference: PositionPreference,
    custom_position: CustomPosition | None,
    margin: float,
) -> tuple[tuple[float, float, float, float], bool]:
    """Find a displayed-page free-space rectangle, returning ``(rect, optimal)``."""
    page_width = float(page.rect.width)
    page_height = float(page.rect.height)

    if custom_position is not None and preference is not PositionPreference.CUSTOM:
        raise ValueError("custom_position requires PositionPreference.CUSTOM")
    if preference is PositionPreference.CUSTOM:
        if custom_position is None:
            raise ValueError("custom_position is required for CUSTOM preference")
        if not isinstance(custom_position, CustomPosition):
            raise TypeError("custom_position must be a CustomPosition")
        return (
            resolve_custom_display_rect(
                custom_position,
                page_width,
                page_height,
                width_pt,
                height_pt,
            ),
            True,
        )

    page_margin = min(margin, page_width * 0.1, page_height * 0.1)
    page_margin = max(0.0, page_margin)

    def clamped(x0: float, y0: float) -> tuple[float, float, float, float]:
        x0 = min(max(x0, 0.0), max(0.0, page_width - width_pt))
        y0 = min(max(y0, 0.0), max(0.0, page_height - height_pt))
        return (x0, y0, x0 + width_pt, y0 + height_pt)

    if preference is not PositionPreference.AUTO:
        positions = {
            PositionPreference.BOTTOM_RIGHT: (
                page_width - page_margin - width_pt,
                page_height - page_margin - height_pt,
            ),
            PositionPreference.BOTTOM_LEFT: (
                page_margin,
                page_height - page_margin - height_pt,
            ),
            PositionPreference.BOTTOM_CENTER: (
                (page_width - width_pt) / 2.0,
                page_height - page_margin - height_pt,
            ),
            PositionPreference.TOP_RIGHT: (
                page_width - page_margin - width_pt,
                page_margin,
            ),
            PositionPreference.TOP_LEFT: (page_margin, page_margin),
        }
        if preference not in positions:
            raise ValueError(f"Unsupported position preference: {preference!r}")
        return clamped(*positions[preference]), True

    usable_width = page_width - 2.0 * page_margin - width_pt
    usable_height = page_height - 2.0 * page_margin - height_pt
    if usable_width <= 0.0 or usable_height <= 0.0:
        return (
            clamped(
                page_width - page_margin - width_pt,
                page_height - page_margin - height_pt,
            ),
            False,
        )
    cell_width = usable_width / _FREE_SPACE_GRID_SIZE
    cell_height = usable_height / _FREE_SPACE_GRID_SIZE
    for row in range(_FREE_SPACE_GRID_SIZE - 1, -1, -1):
        for col in range(_FREE_SPACE_GRID_SIZE - 1, -1, -1):
            x0 = page_margin + col * cell_width
            y0 = page_margin + row * cell_height
            candidate = (x0, y0, x0 + width_pt, y0 + height_pt)
            if _candidate_is_clear(candidate, boxes, _FREE_SPACE_CONTENT_MARGIN):
                return candidate, True
    return (
        clamped(
            page_width - page_margin - width_pt,
            page_height - page_margin - height_pt,
        ),
        False,
    )


def find_new_field_placement(
    pdf_path: Path | str,
    *,
    width_pt: float,
    height_pt: float,
    page_spec: int | str = "last",
    position_preference: PositionPreference = PositionPreference.AUTO,
    custom_position: CustomPosition | None = None,
    password: str | None = None,
    margin: float = DEFAULT_PAGE_MARGIN,
) -> NewFieldPlacement:
    """Resolve a new visible signature placement: label anchor, then free space.

    Image-only / text-layer-less PDFs fall back to the free-space finder and
    carry a low-confidence warning. No OCR is attempted. Free-space placement
    is computed in displayed page space and converted to PDF user space so
    rotated pages and CropBox offsets stay consistent.
    """
    path = Path(pdf_path)
    anchor = find_label_anchor(
        path,
        width_pt=width_pt,
        height_pt=height_pt,
        page_spec=page_spec,
        password=password,
        margin=margin,
    )
    if anchor.page_index is not None and anchor.rect is not None:
        return NewFieldPlacement(
            page_index=anchor.page_index,
            rect=anchor.rect,
            source="label",
            confidence="high",
            matched_label=anchor.matched_label,
            warnings=anchor.warnings,
        )

    warnings = list(anchor.warnings)
    pages = list(anchor.searched_pages)
    page_index = pages[0] if pages else 0
    doc = _open_document(path, password)
    try:
        if page_index < 0 or page_index >= len(doc):
            page_index = len(doc) - 1
        page = doc[page_index]
        words = _page_words(page)
        boxes = _avoidance_boxes(page, words)
        display_rect, optimal = _free_space_display_rect(
            page,
            boxes,
            width_pt,
            height_pt,
            position_preference,
            custom_position,
            margin,
        )
        pdf_box = display_rect_to_pdf_box(page, display_rect)
    finally:
        doc.close()

    if not optimal:
        warnings.append(
            _("No free space found; using fallback placement which may overlap content")
        )
    if any(_intersects_strict(display_rect, box) for box in boxes):
        overlap_message = _("Placement may overlap existing page content")
        if overlap_message not in warnings:
            warnings.append(overlap_message)
    return NewFieldPlacement(
        page_index=page_index,
        rect=pdf_box,
        source="free_space",
        confidence="low" if not anchor.has_text_layer else "high",
        matched_label=None,
        warnings=tuple(warnings),
    )


__all__ = [
    "DEFAULT_CONTENT_MARGIN",
    "DEFAULT_LABEL_GAP",
    "DEFAULT_PAGE_MARGIN",
    "LABEL_LEXICON",
    "LabelAnchorResult",
    "NewFieldPlacement",
    "find_label_anchor",
    "find_new_field_placement",
    "normalize_label_text",
    "resolve_page_indices",
]
