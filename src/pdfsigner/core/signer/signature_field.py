"""
signature_field.py - Signature field creation logic

Author: Homero Thompson del Lago del Terror

Handles signature field positioning and creation for PDF signing.
"""

from dataclasses import dataclass
from pathlib import Path

from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.fields import SigFieldSpec

from pdfsigner.core.pdf_analyzer.content_analyzer import ContentAnalyzer
from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import (
    PositionFinder,
    PositionPreference,
)
from pdfsigner.core.pdf_security import authenticate_reader
from pdfsigner.core.signer.signature_fields import next_free_signature_field_name
from pdfsigner.exceptions import SigningError


@dataclass
class StampPosition:
    """Position for a visual stamp on a page."""

    page: int  # 0-based page index
    x: float  # X coordinate in PDF points
    y: float  # Y coordinate in PDF points
    width: float  # Width in PDF points
    height: float  # Height in PDF points


def parse_page_range(page_str: str, total_pages: int) -> list[int]:
    """
    Parses a page range string into a list of page indices.

    Supports formats:
    - "1,3,4" -> pages 1, 3, 4
    - "1-3" -> pages 1, 2, 3
    - "1-3,5,7-9" -> pages 1, 2, 3, 5, 7, 8, 9

    Args:
        page_str: Page range string (1-based)
        total_pages: Total number of pages

    Returns:
        List of page indices (0-based), sorted and deduplicated
    """
    pages = set()

    for part in page_str.replace(" ", "").split(","):
        if not part:
            continue

        if "-" in part:
            # Range like "1-3"
            try:
                start, end = part.split("-", 1)
                start_num = int(start)
                end_num = int(end)
                for p in range(start_num, end_num + 1):
                    if 1 <= p <= total_pages:
                        pages.add(p - 1)  # Convert to 0-based
            except ValueError:
                continue
        else:
            # Single page like "3"
            try:
                p = int(part)
                if 1 <= p <= total_pages:
                    pages.add(p - 1)  # Convert to 0-based
            except ValueError:
                continue

    return sorted(pages)


def get_pages_to_sign(
    total_pages: int,
    page_setting: int | str,
) -> list[int]:
    """
    Determines which pages should have visible signature stamps.

    Args:
        total_pages: Total number of pages in the PDF
        page_setting: "last", "first", "all", page number, or range "1,3,4" / "1-3"

    Returns:
        List of page indices (0-based)
    """
    if page_setting == "all":
        return list(range(total_pages))
    elif page_setting == "last":
        return [total_pages - 1]
    elif page_setting == "first":
        return [0]
    elif isinstance(page_setting, int):
        return [min(page_setting, total_pages - 1)]
    elif isinstance(page_setting, str):
        # Try to parse as custom range "1,3,4" or "1-3"
        parsed = parse_page_range(page_setting, total_pages)
        if parsed:
            return parsed
        # Fallback to last page
        return [total_pages - 1]
    else:
        return [total_pages - 1]


def mm_to_points(mm: float) -> float:
    """Converts millimeters to PDF points."""
    return mm * 72 / 25.4


@dataclass
class SignatureFieldResult:
    """Result of creating signature field with optional visual stamps."""

    field_spec: SigFieldSpec | None  # The actual signature field (None if invisible)
    visual_stamps: list[StampPosition]  # Positions for visual-only stamps on other pages


def create_signature_field_specs(
    pdf_path: Path,
    visible: bool,
    page_setting: int | str,
    width_mm: float,
    height_mm: float,
    position_preference: PositionPreference,
    existing_signature_count: int = 0,
    *,
    custom_position: CustomPosition | None = None,
    password: str | None = None,
) -> list[SigFieldSpec]:
    """
    Creates visible signature field specifications.

    NOTE: This function now returns only ONE SigFieldSpec (the main signature).
    For multiple pages, use create_signature_field_with_stamps() instead,
    which returns both the signature field and positions for visual stamps.

    Args:
        pdf_path: Path to the PDF
        visible: Whether signature should be visible
        page_setting: Page specification ("last", "first", "all", number, or range)
        width_mm: Signature width in millimeters
        height_mm: Signature height in millimeters
        position_preference: Position preference strategy
        existing_signature_count: Number of existing signatures in the PDF
        custom_position: Normalized custom position for CUSTOM preference

    Returns:
        List with one SigFieldSpec (empty if invisible signature)
    """
    if not visible:
        return []

    result = create_signature_field_with_stamps(
        pdf_path,
        visible,
        page_setting,
        width_mm,
        height_mm,
        position_preference,
        existing_signature_count,
        custom_position=custom_position,
        password=password,
    )

    if result.field_spec:
        return [result.field_spec]
    return []


def create_signature_field_with_stamps(
    pdf_path: Path,
    visible: bool,
    page_setting: int | str,
    width_mm: float,
    height_mm: float,
    position_preference: PositionPreference,
    existing_signature_count: int = 0,
    *,
    custom_position: CustomPosition | None = None,
    password: str | None = None,
) -> SignatureFieldResult:
    """
    Creates a signature field and positions for visual stamps on other pages.

    For multi-page signing, only ONE signature field is created (pyHanko limitation).
    Additional pages get visual stamps (PNG images) without digital signature.

    Args:
        pdf_path: Path to the PDF
        visible: Whether signature should be visible
        page_setting: Page specification ("last", "first", "all", number, or range)
        width_mm: Signature width in millimeters
        height_mm: Signature height in millimeters
        position_preference: Position preference strategy
        existing_signature_count: Number of existing signatures in the PDF
        custom_position: Normalized custom position for CUSTOM preference

    Returns:
        SignatureFieldResult with field_spec and visual_stamps positions
    """
    if not visible:
        return SignatureFieldResult(field_spec=None, visual_stamps=[])

    # Generate a unique field name considering both signed and empty fields.
    with Path(pdf_path).open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        authenticate_reader(reader, password)
        field_name = next_free_signature_field_name(reader)

    field_spec = None
    visual_stamps: list[StampPosition] = []

    with ContentAnalyzer(pdf_path, password=password) as analyzer:
        total_pages = analyzer.page_count
        pages_to_sign = get_pages_to_sign(total_pages, page_setting)

        finder = PositionFinder(analyzer)
        sig_width = mm_to_points(width_mm)
        sig_height = mm_to_points(height_mm)

        for idx, page_num in enumerate(pages_to_sign):
            # Find optimal position for this page
            position = finder.find_position(
                page_num,
                sig_width,
                sig_height,
                position_preference,
                custom_position=custom_position,
            )

            if idx == 0:
                # First page: create the actual signature field
                box = (
                    position.x,
                    position.y,
                    position.x + position.width,
                    position.y + position.height,
                )
                field_spec = SigFieldSpec(
                    sig_field_name=field_name,
                    on_page=page_num,
                    box=box,
                )
            else:
                # Other pages: save position for visual stamp
                visual_stamps.append(
                    StampPosition(
                        page=page_num,
                        x=position.x,
                        y=position.y,
                        width=position.width,
                        height=position.height,
                    )
                )

    return SignatureFieldResult(field_spec=field_spec, visual_stamps=visual_stamps)


def create_signature_field_with_placement(
    pdf_path: Path,
    placement,
    *,
    visible: bool,
    page_setting: int | str,
    width_mm: float,
    height_mm: float,
    position_preference: PositionPreference,
    custom_position: CustomPosition | None = None,
    password: str | None = None,
) -> SignatureFieldResult:
    """Create a signature field at an explicit reviewed placement.

    The reviewed ``placement.rect`` (PDF user space) and ``page_index`` are
    used exactly as provided; no position recomputation happens for the primary
    signature field. Additional pages selected by ``page_setting`` still get
    visual-only stamps positioned by the free-space finder, excluding the
    primary placement page.
    """
    from pdfsigner.core.signer.signing_plan import Placement

    if not isinstance(placement, Placement):
        raise TypeError("placement must be a Placement instance")

    with Path(pdf_path).open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        authenticate_reader(reader, password)
        field_name = next_free_signature_field_name(reader)

    with ContentAnalyzer(pdf_path, password=password) as analyzer:
        total_pages = analyzer.page_count
        if placement.page_index < 0 or placement.page_index >= total_pages:
            raise SigningError(
                f"Placement page index {placement.page_index} is out of range "
                f"for a {total_pages}-page PDF"
            )

        field_spec = SigFieldSpec(
            sig_field_name=field_name,
            on_page=placement.page_index,
            box=placement.rect,
        )
        visual_stamps: list[StampPosition] = []
        if visible:
            pages_to_sign = get_pages_to_sign(total_pages, page_setting)
            if len(pages_to_sign) > 1:
                finder = PositionFinder(analyzer)
                sig_width = mm_to_points(width_mm)
                sig_height = mm_to_points(height_mm)
                for page_num in pages_to_sign:
                    if page_num == placement.page_index:
                        continue
                    position = finder.find_position(
                        page_num,
                        sig_width,
                        sig_height,
                        position_preference,
                        custom_position=custom_position,
                    )
                    visual_stamps.append(
                        StampPosition(
                            page=page_num,
                            x=position.x,
                            y=position.y,
                            width=position.width,
                            height=position.height,
                        )
                    )

    return SignatureFieldResult(field_spec=field_spec, visual_stamps=visual_stamps)
