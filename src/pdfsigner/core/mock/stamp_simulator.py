"""
stamp_simulator.py - Visual stamp simulation for dry-run mode

Author: Homero Thompson del Lago del Terror

Adds visual stamps to PDFs to simulate signature placement.
Now includes real QR code generation for demo purposes.
"""

import io
import math
import shutil
from datetime import UTC, datetime
from pathlib import Path

import fitz  # PyMuPDF
from loguru import logger
from PIL import Image, ImageDraw, ImageFont

from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    display_rect_to_pdf_box,
    fit_stamp_in_box,
    pdf_box_to_fitz_rect,
    resolve_custom_display_rect,
)
from pdfsigner.core.stamp.qr_generator import generate_qr_image
from pdfsigner.core.stamp.qr_payload import encode_qr_payload

# Demo signer data for realistic simulation
DEMO_SIGNER_NAME = "John Smith (DEMO)"
DEMO_ORGANIZATION = "Acme Corp (DEMO)"
DEMO_SERIAL = "1234567890ABCDEF"

# Stamp dimensions in pixels (150 DPI for high quality)
# Physical size: ~3" x 1.1" at 150 DPI
STAMP_WIDTH_PX = 460
STAMP_HEIGHT_PX = 170
QR_SIZE_PX = 140
PADDING_PX = 10
DEMO_CERT_MARKER = b"PDFSigner dry-run demo certificate"


def parse_page_spec(page_spec: str | int, total_pages: int) -> list[int]:
    """
    Parses page specification into list of page numbers.

    Args:
        page_spec: Page specification ("last", "all", int, or "1,2,3")
        total_pages: Total number of pages in document

    Returns:
        List of 0-indexed page numbers
    """
    if isinstance(page_spec, int) and not isinstance(page_spec, bool):
        return [min(max(page_spec, 0), total_pages - 1)]

    if page_spec == "last":
        return [total_pages - 1]

    if page_spec == "first":
        return [0]

    if page_spec == "all":
        return list(range(total_pages))

    # Parse comma-separated list or ranges (matches signature_field.get_pages_to_sign)
    try:
        pages: list[int] = []
        for part in str(page_spec).replace(" ", "").split(","):
            if not part:
                continue
            if "-" in part:
                start, end = part.split("-", 1)
                pages.extend(range(int(start) - 1, int(end)))
            else:
                pages.append(int(part) - 1)
        valid_pages = sorted({p for p in pages if 0 <= p < total_pages})
        return valid_pages or [total_pages - 1]
    except ValueError:
        logger.warning(f"[DRY-RUN] Invalid page spec: {page_spec}, using last page")
        return [total_pages - 1]


def get_stamp_rect(
    page_width: float,
    page_height: float,
    position: str,
    stamp_width: float = 140,
    stamp_height: float = 50,
    margin: float = 10,
) -> fitz.Rect:
    """
    Calculates stamp rectangle based on position preference.

    PyMuPDF uses (0,0) at TOP-LEFT with Y increasing downward.
    So: low Y = top, high Y = bottom.

    Args:
        page_width: Page width in points
        page_height: Page height in points
        position: Position preference (bottom_right, top_left, etc.)
        stamp_width: Stamp width
        stamp_height: Stamp height
        margin: Margin from page edge

    Returns:
        fitz.Rect for stamp placement
    """
    positions = {
        "bottom_right": (
            page_width - margin - stamp_width,
            page_height - margin - stamp_height,
        ),
        "bottom_left": (margin, page_height - margin - stamp_height),
        "bottom_center": (
            (page_width - stamp_width) / 2,
            page_height - margin - stamp_height,
        ),
        "top_right": (page_width - margin - stamp_width, margin),
        "top_left": (margin, margin),
        "top_center": ((page_width - stamp_width) / 2, margin),
        "auto": (
            page_width - margin - stamp_width,
            page_height - margin - stamp_height,
        ),  # Default to bottom_right
    }

    x, y = positions.get(position, positions["bottom_right"])
    return fitz.Rect(x, y, x + stamp_width, y + stamp_height)


def _get_font(size: int) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    """Try to load a system font, fallback to default."""
    font_names = [
        "DejaVuSans.ttf",
        "DejaVuSans-Bold.ttf",
        "FreeSans.ttf",
        "Arial.ttf",
        "LiberationSans-Regular.ttf",
    ]
    for font_name in font_names:
        try:
            return ImageFont.truetype(font_name, size)
        except OSError:
            continue
    return ImageFont.load_default()


def _demo_qr_payload(input_path: Path) -> str:
    """Build a valid v1 demo payload from the input file prefix."""
    from pdfsigner.core.stamp.qr_payload import build_prefix_payload_from_file

    try:
        return build_prefix_payload_from_file("Signature1", DEMO_CERT_MARKER, input_path)
    except Exception:
        return encode_qr_payload(
            field_name="Signature1",
            cert_der=DEMO_CERT_MARKER,
            scope="prefix",
            prefix=b"",
        )


def _create_demo_stamp_image(
    document_hash: str,
    timestamp: datetime,
    qr_enabled: bool = False,
    qr_position: str = "left",
    qr_payload: str | None = None,
) -> bytes:
    """
    Creates a demo stamp image with realistic signature appearance at 150 DPI.

    Args:
        document_hash: SHA-256 hash of the document
        timestamp: Signing timestamp
        qr_enabled: Whether to include QR code
        qr_position: "left" or "right" for QR placement

    Returns:
        PNG image bytes
    """
    # Determine dimensions (150 DPI)
    if qr_enabled:
        width = STAMP_WIDTH_PX
        height = STAMP_HEIGHT_PX
    else:
        width = 380  # ~2.5" at 150 DPI
        height = 130  # ~0.9" at 150 DPI

    # Create canvas with white background
    stamp = Image.new("RGB", (width, height), color="white")
    draw = ImageDraw.Draw(stamp)

    # Draw border (dark blue like real signatures)
    border_color = (0, 0, 128)  # Dark blue
    draw.rectangle([(0, 0), (width - 1, height - 1)], outline=border_color, width=3)

    # Load fonts (scaled for 150 DPI)
    font_header = _get_font(18)
    font_large = _get_font(22)
    font_medium = _get_font(16)
    font_small = _get_font(14)

    # Text colors
    text_color = (0, 0, 100)
    gray_color = (80, 80, 80)

    if qr_enabled:
        # Generate a real (new-format) v1 demo payload when none is supplied.
        _ = document_hash
        payload = qr_payload or encode_qr_payload(
            field_name="Signature1",
            cert_der=DEMO_CERT_MARKER,
            scope="prefix",
            prefix=b"",
        )
        qr_img = generate_qr_image(payload, size_px=QR_SIZE_PX, border=1)

        # Position QR
        if qr_position == "left":
            qr_x = PADDING_PX + 5
            text_x = QR_SIZE_PX + PADDING_PX + 20
        else:
            qr_x = width - QR_SIZE_PX - PADDING_PX - 5
            text_x = PADDING_PX + 10

        qr_y = (height - QR_SIZE_PX) // 2
        stamp.paste(qr_img, (qr_x, qr_y))

        # Draw text to the side of QR
        text_y = PADDING_PX + 8

        # Header
        draw.text((text_x, text_y), "Digitally Signed", fill=text_color, font=font_header)
        text_y += 24

        # Signer name
        display_name = DEMO_SIGNER_NAME
        if len(display_name) > 25:
            display_name = display_name[:22] + "..."
        draw.text((text_x, text_y), display_name, fill=text_color, font=font_large)
        text_y += 28

        # Organization
        draw.text((text_x, text_y), DEMO_ORGANIZATION, fill=gray_color, font=font_medium)
        text_y += 22

        # Timestamp
        ts_str = timestamp.strftime("%Y-%m-%d %H:%M:%S")
        draw.text((text_x, text_y), ts_str, fill=gray_color, font=font_small)
        text_y += 20

        # Demo indicator
        draw.text((text_x, text_y), "[DEMO MODE]", fill=(200, 0, 0), font=font_small)

    else:
        # Text-only stamp (no QR)
        text_x = PADDING_PX + 15
        text_y = PADDING_PX + 8

        # Header
        draw.text((text_x, text_y), "Digitally Signed", fill=text_color, font=font_header)
        text_y += 26

        # Signer name
        draw.text((text_x, text_y), DEMO_SIGNER_NAME, fill=text_color, font=font_large)
        text_y += 30

        # Organization
        draw.text((text_x, text_y), DEMO_ORGANIZATION, fill=gray_color, font=font_medium)
        text_y += 24

        # Timestamp
        ts_str = timestamp.strftime("%Y-%m-%d %H:%M:%S")
        draw.text((text_x, text_y), ts_str, fill=gray_color, font=font_small)

    # Convert to bytes
    img_bytes = io.BytesIO()
    stamp.save(img_bytes, format="PNG")
    img_bytes.seek(0)
    return img_bytes.getvalue()


def _calculate_demo_hash(pdf_path: Path) -> str:
    """Calculate a demo hash for the PDF (first 64 chars of SHA-256)."""
    import hashlib

    hasher = hashlib.sha256()
    with open(pdf_path, "rb") as f:
        # Read in chunks for large files
        for chunk in iter(lambda: f.read(8192), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _render_template_stamp_for_dryrun(
    template_name: str,
    input_path: Path,
    *,
    qr_enabled: bool = False,
    qr_position: str = "left",
    qr_payload: str | None = None,
) -> tuple[bytes, int, int, float, float] | None:
    """Render a template with demo signer/org data for dry-run stamping.

    Returns ``(png_bytes, image_width_px, image_height_px, width_pt, height_pt)``
    or ``None`` if loading/rendering fails.
    """
    try:
        from pdfsigner.core.signature import load_template
        from pdfsigner.core.signer.pdf_signer import SignatureAppearance
        from pdfsigner.core.signer.stamp_builder import render_template_stamp_image

        template = load_template(template_name)
        if template is None:
            logger.warning(f"[DRY-RUN] Template not found: {template_name}")
            return None

        image = render_template_stamp_image(
            template_name,
            DEMO_SIGNER_NAME,
            input_path,
            SignatureAppearance(
                visible=True,
                qr_enabled=qr_enabled,
                qr_position=qr_position,
            ),
            organization=DEMO_ORGANIZATION,
            qr_payload=qr_payload,
        )
        if image is None:
            return None

        img_bytes = io.BytesIO()
        image.save(img_bytes, format="PNG")
        width_pt = template.width_mm * 72 / 25.4
        height_pt = template.height_mm * 72 / 25.4
        return (
            img_bytes.getvalue(),
            image.width,
            image.height,
            width_pt,
            height_pt,
        )
    except Exception as e:
        logger.warning(f"[DRY-RUN] Could not render template '{template_name}': {e}")
        return None


def _validate_positive_pt(name: str, value: float | None) -> None:
    if value is None:
        return
    if (
        not isinstance(value, (int, float))
        or isinstance(value, bool)
        or not math.isfinite(float(value))
        or float(value) <= 0
    ):
        raise ValueError(f"{name} must be positive and finite")


def add_stamp_to_pdf(
    input_path: Path,
    output_path: Path,
    page_spec: str | int = "last",
    visible: bool = True,
    position: str = "bottom_right",
    qr_enabled: bool = False,
    *,
    custom_position: CustomPosition | None = None,
    stamp_width_pt: float | None = None,
    stamp_height_pt: float | None = None,
    template_name: str | None = None,
    qr_position: str = "left",
) -> None:
    """
    Adds visual stamp to PDF in dry-run mode at 150 DPI quality.

    Creates a realistic signature appearance with:
    - Real QR code (if enabled) containing document hash, signer, timestamp
    - Demo signer information
    - High quality rendering

    Args:
        input_path: Input PDF path
        output_path: Output PDF path
        page_spec: Page specification
        visible: Whether to add visible stamp
        position: Position preference (bottom_right, top_left, etc.)
        qr_enabled: Include QR verification code in stamp
        custom_position: Normalized custom stamp center in display space
        stamp_width_pt: Explicit stamp width in PDF points
        stamp_height_pt: Explicit stamp height in PDF points
        template_name: Name of a signature template to render instead of demo stamp
    """
    if not visible:
        # Just copy if no visible signature
        shutil.copy2(input_path, output_path)
        logger.info("[DRY-RUN] Invisible signature - copied without stamp")
        return

    if position == "custom" and custom_position is None:
        raise ValueError("custom_position is required when position is 'custom'")
    if custom_position is not None and not isinstance(custom_position, CustomPosition):
        raise TypeError("custom_position must be a CustomPosition")
    _validate_positive_pt("stamp_width_pt", stamp_width_pt)
    _validate_positive_pt("stamp_height_pt", stamp_height_pt)
    if template_name == "":
        template_name = None
    if template_name is not None and not isinstance(template_name, str):
        raise TypeError("template_name must be a string or None")

    legacy_placement = (
        custom_position is None
        and stamp_width_pt is None
        and stamp_height_pt is None
        and template_name is None
    )

    doc = fitz.open(input_path)
    try:
        timestamp = datetime.now(UTC)

        # Calculate document hash for QR
        doc_hash = _calculate_demo_hash(input_path)

        # Legacy demo dimensions in PDF points (72 DPI)
        if qr_enabled:
            # 460x170 px at 150 DPI = ~3.07" x 1.13" = 221 x 82 points
            legacy_width_pt = 221
            legacy_height_pt = 82
        else:
            # 380x130 px at 150 DPI = ~2.53" x 0.87" = 182 x 63 points
            legacy_width_pt = 182
            legacy_height_pt = 63

        demo_qr_payload = _demo_qr_payload(input_path) if (qr_enabled or template_name) else None

        template_result = None
        if template_name:
            template_result = _render_template_stamp_for_dryrun(
                template_name,
                input_path,
                qr_enabled=qr_enabled,
                qr_position=qr_position,
                qr_payload=demo_qr_payload,
            )

        if template_result is not None:
            (
                stamp_image_bytes,
                image_width_px,
                image_height_px,
                base_width_pt,
                base_height_pt,
            ) = template_result
        else:
            # Create demo stamp image at 150 DPI
            stamp_image_bytes = _create_demo_stamp_image(
                document_hash=doc_hash,
                timestamp=timestamp,
                qr_enabled=qr_enabled,
                qr_position=qr_position,
                qr_payload=demo_qr_payload,
            )
            image_width_px = STAMP_WIDTH_PX if qr_enabled else 380
            image_height_px = STAMP_HEIGHT_PX if qr_enabled else 130
            base_width_pt = float(legacy_width_pt)
            base_height_pt = float(legacy_height_pt)

        stamp_width = float(stamp_width_pt) if stamp_width_pt is not None else base_width_pt
        stamp_height = float(stamp_height_pt) if stamp_height_pt is not None else base_height_pt

        pages_to_stamp = parse_page_spec(page_spec, len(doc))

        for page_num in pages_to_stamp:
            if 0 <= page_num < len(doc):
                page = doc[page_num]

                if legacy_placement:
                    # Legacy direct-call path: preserve previous rectangle sizing
                    # and image insertion semantics.
                    rect = get_stamp_rect(
                        page.rect.width,
                        page.rect.height,
                        position,
                        stamp_width=legacy_width_pt,
                        stamp_height=legacy_height_pt,
                    )
                    page.insert_image(rect, stream=stamp_image_bytes)
                    continue

                if custom_position is not None:
                    field_display_rect = resolve_custom_display_rect(
                        custom_position,
                        page.rect.width,
                        page.rect.height,
                        stamp_width,
                        stamp_height,
                    )
                else:
                    field_rect = get_stamp_rect(
                        page.rect.width,
                        page.rect.height,
                        position,
                        stamp_width=stamp_width,
                        stamp_height=stamp_height,
                    )
                    field_display_rect = (
                        field_rect.x0,
                        field_rect.y0,
                        field_rect.x1,
                        field_rect.y1,
                    )

                fx0, fy0, fx1, fy1 = field_display_rect
                x_off, y_off, img_w, img_h = fit_stamp_in_box(
                    float(image_width_px),
                    float(image_height_px),
                    fx1 - fx0,
                    fy1 - fy0,
                )
                image_display_rect = (
                    fx0 + x_off,
                    fy0 + y_off,
                    fx0 + x_off + img_w,
                    fy0 + y_off + img_h,
                )

                pdf_box = display_rect_to_pdf_box(page, image_display_rect)
                fitz_rect = pdf_box_to_fitz_rect(page, pdf_box)
                page.insert_image(
                    fitz_rect,
                    stream=stamp_image_bytes,
                    keep_proportion=False,
                    rotate=page.rotation,
                )

        doc.save(output_path)
    finally:
        doc.close()

    qr_info = " with QR" if qr_enabled else ""
    logger.info(f"[DRY-RUN] Added stamp{qr_info} at '{position}' to {len(pages_to_stamp)} page(s)")
