"""
stamp_builder.py - Stamp building for PDF signatures

Author: Homero Thompson del Lago del Terror

Handles visual stamp creation for PDF signatures:
- Template rendering with QR codes
- Visual stamp placement on PDF pages
- Stamp style configuration (text, image, QR)
"""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING

from loguru import logger
from PIL import Image

from pdfsigner.exceptions import SigningError

if TYPE_CHECKING:
    from pdfsigner.core.signature.template import Template
    from pdfsigner.core.signer.pdf_signer import SignatureAppearance


_PAGE_ROTATION_TRANSPOSE = {
    90: Image.Transpose.ROTATE_90,
    180: Image.Transpose.ROTATE_180,
    270: Image.Transpose.ROTATE_270,
}


def _normalize_page_rotation(page_rotation: int) -> int:
    """Normalize a PDF /Rotate value to 0, 90, 180 or 270 degrees."""
    try:
        rotation = int(page_rotation) % 360
    except (TypeError, ValueError):
        return 0
    if rotation in _PAGE_ROTATION_TRANSPOSE or rotation == 0:
        return rotation
    logger.warning(f"Unsupported page rotation {page_rotation!r}; using 0")
    return 0


def _rotate_stamp_image_for_page(image: Image.Image, page_rotation: int) -> Image.Image:
    """Pre-rotate an image so it displays upright after the page /Rotate.

    PDF viewers rotate a page clockwise by the /Rotate value. Pillow's
    ``ROTATE_90``/``ROTATE_270`` transforms rotate counter-clockwise, so
    applying the matching transpose cancels the viewer rotation.
    """
    rotation = _normalize_page_rotation(page_rotation)
    transpose = _PAGE_ROTATION_TRANSPOSE.get(rotation)
    if transpose is None:
        return image
    return image.transpose(transpose)


def _layout_alignment_for_rotation(page_rotation: int) -> tuple:
    """Return PDF-space alignment that anchors bottom-left in display space."""
    from pyhanko.pdf_utils.layout import AxisAlignment

    rotation = _normalize_page_rotation(page_rotation)
    alignments = {
        0: (AxisAlignment.ALIGN_MIN, AxisAlignment.ALIGN_MIN),
        90: (AxisAlignment.ALIGN_MAX, AxisAlignment.ALIGN_MIN),
        180: (AxisAlignment.ALIGN_MAX, AxisAlignment.ALIGN_MAX),
        270: (AxisAlignment.ALIGN_MIN, AxisAlignment.ALIGN_MAX),
    }
    return alignments[rotation]


def create_stretch_layout(page_rotation: int = 0, *, stretch_fill: bool = False):
    """Create the standard stretch layout for stamp styles.

    Args:
        page_rotation: Page /Rotate value used to keep bottom-left anchoring
            consistent in displayed page space.
        stretch_fill: Stretch content non-uniformly to fill the box instead
            of preserving the background aspect ratio.

    Returns:
        SimpleBoxLayoutRule configured for full-stretch with no margins
    """
    from pyhanko.pdf_utils.layout import (
        InnerScaling,
        Margins,
        SimpleBoxLayoutRule,
    )

    x_align, y_align = _layout_alignment_for_rotation(page_rotation)
    return SimpleBoxLayoutRule(
        x_align=x_align,
        y_align=y_align,
        inner_content_scaling=(
            InnerScaling.STRETCH_FILL if stretch_fill else InnerScaling.STRETCH_TO_FIT
        ),
        margins=Margins(left=0, right=0, top=0, bottom=0),
    )


def _rasterize_text_stamp_style(
    style,
    width_mm: float,
    height_mm: float,
    signer_name: str | None,
) -> Image.Image | None:
    """Render a pyHanko text/image stamp style to a PIL image without PyMuPDF.

    This is used for raw text/image stamps and for rotated pages, where the
    stamp must be pre-rotated as a raster so the viewer's page rotation leaves
    it upright. Rendering directly with Pillow avoids writing any temporary PDF
    with PyMuPDF during the signing flow.
    """
    try:
        from PIL import ImageDraw, ImageFont

        width_px, height_px = _stamp_pixel_dimensions(width_mm, height_mm)
        if not (width_px > 0 and height_px > 0):
            return None

        image = Image.new("RGB", (width_px, height_px), "white")
        background = getattr(style, "background", None)
        background_image = getattr(background, "image", None) if background is not None else None
        if isinstance(background_image, Image.Image):
            pad = max(1, int(min(width_px, height_px) * 0.05))
            available_width = max(1, width_px - 2 * pad)
            available_height = max(1, height_px - 2 * pad)
            scale = min(
                available_width / background_image.width,
                available_height / background_image.height,
            )
            target_size = (
                max(1, int(background_image.width * scale)),
                max(1, int(background_image.height * scale)),
            )
            resized = background_image.convert("RGBA").resize(target_size, Image.Resampling.LANCZOS)
            image.paste(
                resized,
                ((width_px - target_size[0]) // 2, (height_px - target_size[1]) // 2),
                resized,
            )

        stamp_text = getattr(style, "stamp_text", "") or ""
        timestamp_format = getattr(style, "timestamp_format", "%Y-%m-%d %H:%M:%S %Z")
        try:
            timestamp = datetime.now(UTC).strftime(timestamp_format)
        except ValueError:
            timestamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S %Z")
        try:
            text = stamp_text % {
                "signer": signer_name or "Digital Signature",
                "ts": timestamp,
            }
        except (KeyError, TypeError, ValueError):
            text = stamp_text

        if text:
            lines = text.splitlines() or [text]
            font_size = max(10, int(height_px / max(4, len(lines) + 1) * 0.7))
            font: ImageFont.FreeTypeFont | ImageFont.ImageFont
            try:
                font = ImageFont.truetype("DejaVuSans.ttf", font_size)
            except OSError:
                font = ImageFont.load_default()
            line_height = font_size + max(2, font_size // 4)
            total_height = line_height * len(lines)
            start_y = max(0, (height_px - total_height) // 2)
            draw = ImageDraw.Draw(image)
            padding = max(2, width_px // 40)
            for line_index, line in enumerate(lines):
                draw.text(
                    (padding, start_y + line_index * line_height),
                    line,
                    fill="black",
                    font=font,
                )

        border_width = getattr(style, "border_width", 0) or 0
        if border_width:
            width_pt = float(width_mm) * 72.0 / 25.4
            if width_pt > 0:
                border_px = max(1, int(round(border_width * width_px / width_pt)))
                border_color = getattr(style, "border_color", None)
                outline: tuple[int, int, int] | str
                if isinstance(border_color, (tuple, list)) and len(border_color) == 3:
                    outline = (
                        max(0, min(255, int(border_color[0] * 255))),
                        max(0, min(255, int(border_color[1] * 255))),
                        max(0, min(255, int(border_color[2] * 255))),
                    )
                else:
                    outline = "black"
                ImageDraw.Draw(image).rectangle(
                    (0, 0, width_px - 1, height_px - 1),
                    outline=outline,
                    width=border_px,
                )
        return image
    except Exception as exc:
        logger.warning(f"Could not rasterize text stamp: {exc}")
        return None


def _mm_to_px(mm: float) -> int:
    """Convert millimeters to pixels at 300 DPI for visual stamp rendering."""
    return max(1, int((float(mm) / 25.4) * 300))


def _stamp_pixel_dimensions(width_mm: float, height_mm: float) -> tuple[int, int]:
    return _mm_to_px(width_mm), _mm_to_px(height_mm)


def _template_has_qr_layer(template: Template) -> bool:
    return any(getattr(layer, "type", None) == "qr" for layer in template.layers)


def _generate_qr_image(
    input_path: Path | None,
    signer_name: str | None,
) -> Image.Image | None:
    """Generate a QR image for the input document, returning None on failure."""
    if not input_path:
        return None
    try:
        from pdfsigner.core.stamp.qr_generator import (
            QRData,
            calculate_document_hash,
            generate_qr_image,
        )

        doc_hash = calculate_document_hash(input_path)
        qr_data = QRData(
            document_hash=doc_hash,
            signer_name=signer_name or "Digital Signature",
        )
        return generate_qr_image(qr_data)
    except Exception as exc:
        logger.warning(f"Could not generate QR stamp image: {exc}")
        return None


def _overlay_qr_on_image(
    stamp_image: Image.Image,
    qr_image: Image.Image,
    qr_position: str = "left",
) -> Image.Image:
    """Overlay a QR image on a rendered stamp at left or right."""
    base = stamp_image.convert("RGBA")
    width, height = base.size
    if width <= 0 or height <= 0:
        return stamp_image
    padding = max(1, int(min(width, height) * 0.05))
    available_height = max(1, height - 2 * padding)
    available_width = max(1, int(width * 0.45))
    qr_size = max(1, min(available_height, available_width))
    qr_resized = qr_image.convert("RGBA").resize(
        (qr_size, qr_size),
        Image.Resampling.LANCZOS,
    )
    if qr_position == "right":
        x = width - qr_size - padding
    else:
        x = padding
    y = (height - qr_size) // 2
    base.paste(qr_resized, (x, y), qr_resized)
    return base.convert("RGB")


def _maybe_overlay_template_qr(
    stamp_image: Image.Image,
    template: Template,
    appearance: SignatureAppearance,
    input_path: Path | None,
    signer_name: str | None,
) -> Image.Image:
    """Overlay a QR code on templates without a QR layer when enabled."""
    if _template_has_qr_layer(template):
        return stamp_image
    if not getattr(appearance, "qr_enabled", False):
        return stamp_image
    qr_image = _generate_qr_image(input_path, signer_name)
    if qr_image is None:
        return stamp_image
    return _overlay_qr_on_image(
        stamp_image,
        qr_image,
        getattr(appearance, "qr_position", "left"),
    )


def _prepare_template_stamp(
    template_name: str,
    signer_name: str | None,
    input_path: Path | None,
    organization: str | None,
) -> tuple[Template, dict[str, str], Path, Image.Image | None] | None:
    """Load a template and prepare its rendering variables and QR image."""
    from pdfsigner.core.signature import get_builtin_templates_dir, load_template

    template = load_template(template_name)
    if not template:
        logger.warning(f"Template not found: {template_name}")
        return None

    # Prepare variables for substitution
    variables = {
        "signer_name": signer_name or "Digital Signature",
        "date": datetime.now(UTC).strftime("%Y-%m-%d %H:%M"),
        "org": organization or "",
    }

    # Check if template has QR layer and generate QR if needed
    qr_image = (
        _generate_qr_image(input_path, signer_name) if _template_has_qr_layer(template) else None
    )

    templates_dir = get_builtin_templates_dir()
    return template, variables, templates_dir, qr_image


def render_template_stamp_image(
    template_name: str,
    signer_name: str | None,
    input_path: Path | None,
    appearance: SignatureAppearance,
    organization: str | None = None,
) -> Image.Image | None:
    """Render a signature stamp template directly to an RGB PIL image.

    Args:
        template_name: Name of template to use
        signer_name: Certificate CN for {signer_name} variable
        input_path: PDF path (for QR hash if template has QR layer)
        appearance: Signature appearance config
        organization: Organization from certificate for {org} variable

    Returns:
        Rendered PIL image or None if failed
    """
    try:
        from pdfsigner.core.signature import render_template_image

        prepared = _prepare_template_stamp(
            template_name,
            signer_name,
            input_path,
            organization,
        )
        if prepared is None:
            return None
        template, variables, templates_dir, qr_image = prepared

        stamp_image = render_template_image(
            template,
            variables=variables,
            templates_dir=templates_dir,
            qr_image=qr_image,
        )
        stamp_image = _maybe_overlay_template_qr(
            stamp_image,
            template,
            appearance,
            input_path,
            signer_name,
        )

        logger.debug(f"Rendered template stamp image: {template_name}")
        return stamp_image

    except Exception as e:
        logger.error(f"Failed to render template image '{template_name}': {e}")
        return None


def render_template_stamp(
    template_name: str,
    signer_name: str | None,
    input_path: Path | None,
    appearance: SignatureAppearance,
    organization: str | None = None,
) -> Path | None:
    """Render a signature stamp using a template to a temporary PNG path.

    Kept for callers that need an image path; signing uses
    :func:`render_template_stamp_image` directly without temp files.

    Args:
        template_name: Name of template to use
        signer_name: Certificate CN for {signer_name} variable
        input_path: PDF path (for QR hash if template has QR layer)
        appearance: Signature appearance config
        organization: Organization from certificate for {org} variable

    Returns:
        Path to rendered PNG or None if failed
    """
    stamp_path: Path | None = None
    try:
        from pdfsigner.core.signature import render_template

        prepared = _prepare_template_stamp(
            template_name,
            signer_name,
            input_path,
            organization,
        )
        if prepared is None:
            return None
        template, variables, templates_dir, qr_image = prepared

        stamp_path = render_template(
            template,
            variables=variables,
            templates_dir=templates_dir,
            qr_image=qr_image,
        )
        if (
            stamp_path
            and not _template_has_qr_layer(template)
            and getattr(appearance, "qr_enabled", False)
            and input_path
        ):
            qr_image_overlay = _generate_qr_image(input_path, signer_name)
            if qr_image_overlay is not None:
                with Image.open(stamp_path) as base_image:
                    overlaid = _overlay_qr_on_image(
                        base_image,
                        qr_image_overlay,
                        getattr(appearance, "qr_position", "left"),
                    )
                overlaid.save(stamp_path, "PNG", dpi=(300, 300))

        logger.debug(f"Rendered template stamp: {stamp_path}")
        return stamp_path

    except Exception as e:
        if stamp_path is not None:
            Path(stamp_path).unlink(missing_ok=True)
        logger.error(f"Failed to render template '{template_name}': {e}")
        return None


def render_raw_stamp_image(
    appearance: SignatureAppearance,
    input_path: Path | None = None,
    signer_name: str | None = None,
    organization: str | None = None,
) -> Image.Image | None:
    """Render a non-template text/image/QR stamp at the appearance size."""
    if not appearance.visible:
        return None
    from dataclasses import replace

    raw_appearance = replace(appearance, template="")
    style = build_stamp_style(
        raw_appearance,
        input_path=input_path,
        signer_name=signer_name,
        organization=organization,
        template_override="",
    )
    if style is None:
        return None
    image = _rasterize_text_stamp_style(
        style,
        raw_appearance.width_mm,
        raw_appearance.height_mm,
        signer_name,
    )
    if image is None:
        return None
    target_size = _stamp_pixel_dimensions(
        raw_appearance.width_mm,
        raw_appearance.height_mm,
    )
    if image.size != target_size:
        image = image.resize(target_size, Image.Resampling.LANCZOS)
    if image.mode == "RGBA":
        background = Image.new("RGB", image.size, "white")
        background.paste(image, mask=image.split()[3])
        return background
    return image.convert("RGB")


def render_raw_stamp(
    appearance: SignatureAppearance,
    input_path: Path | None = None,
    signer_name: str | None = None,
    organization: str | None = None,
) -> Path | None:
    """Render a non-template stamp image to a temporary PNG path."""
    image = render_raw_stamp_image(
        appearance,
        input_path=input_path,
        signer_name=signer_name,
        organization=organization,
    )
    if image is None:
        return None
    import os
    import tempfile

    temp_fd, temp_name = tempfile.mkstemp(suffix=".png", prefix="pdfsigner_raw_stamp_")
    os.close(temp_fd)
    temp_path = Path(temp_name)
    try:
        image.save(temp_path, "PNG", dpi=(300, 300))
    except Exception as exc:
        temp_path.unlink(missing_ok=True)
        logger.warning(f"Could not save raw stamp image: {exc}")
        return None
    return temp_path


def add_visual_stamps_to_pdf(
    input_path: Path,
    output_path: Path,
    stamp_positions: list,
    stamp_image_path: Path,
) -> None:
    """Deprecated compatibility stub for the removed PyMuPDF rewrite path.

    Multi-page visual stamps are now applied incrementally on the same
    pyHanko writer that signs the document (including encrypted and already
    signed PDFs). Rewriting the PDF with PyMuPDF is no longer supported.
    """
    raise SigningError(
        "Multi-page visual stamps are now applied incrementally on the "
        "authenticated writer (including encrypted PDFs); PyMuPDF rewrite "
        "preprocessing was removed"
    )


def build_image_stamp_style(
    image: Image.Image,
    page_rotation: int = 0,
    *,
    stretch_fill: bool = False,
):
    """Build a stamp style from a prepared PIL image for a page rotation."""
    from pyhanko import stamp
    from pyhanko.pdf_utils import images

    rotation = _normalize_page_rotation(page_rotation)
    rotated_image = _rotate_stamp_image_for_page(image, rotation)
    return stamp.TextStampStyle(
        stamp_text="",
        background=images.PdfImage(rotated_image),
        background_opacity=1.0,
        background_layout=create_stretch_layout(rotation, stretch_fill=stretch_fill),
        border_width=0,
    )


def render_stamp_image(
    appearance: SignatureAppearance,
    input_path: Path | None = None,
    signer_name: str | None = None,
    organization: str | None = None,
    template_override: str | None = None,
) -> Image.Image | None:
    """Render the visual stamp once as a PIL image without touching the PDF.

    Handles templates, raw text/image stamps and QR stamps through the same
    appearance rules as :func:`build_stamp_style`, so multi-page visual copies
    match the signed appearance without re-rendering per page.
    """
    if not appearance.visible:
        return None

    style = build_stamp_style(
        appearance,
        input_path=input_path,
        signer_name=signer_name,
        organization=organization,
        template_override=template_override,
        page_rotation=0,
    )
    if style is None:
        return None

    background = getattr(style, "background", None)
    background_image = getattr(background, "image", None) if background is not None else None
    stamp_text = getattr(style, "stamp_text", "")
    if not stamp_text and isinstance(background_image, Image.Image):
        return background_image.copy()

    raster = _rasterize_text_stamp_style(
        style,
        appearance.width_mm,
        appearance.height_mm,
        signer_name,
    )
    if raster is None:
        return None
    target_size = _stamp_pixel_dimensions(
        appearance.width_mm,
        appearance.height_mm,
    )
    if raster.size != target_size:
        raster = raster.resize(target_size, Image.Resampling.LANCZOS)
    if raster.mode == "RGBA":
        background_image = Image.new("RGB", raster.size, "white")
        background_image.paste(raster, mask=raster.split()[3])
        return background_image
    return raster.convert("RGB")


def build_stamp_style(
    appearance: SignatureAppearance,
    input_path: Path | None = None,
    signer_name: str | None = None,
    organization: str | None = None,
    template_override: str | None = None,
    *,
    page_rotation: int = 0,
    stretch_to_rect: bool = False,
):
    """
    Build the visual stamp style for visible signatures.

    Args:
        appearance: Signature appearance configuration
        input_path: Path to PDF (needed for QR hash calculation)
        signer_name: Name of signer from certificate (for QR)
        organization: Organization name from certificate (for {org} variable)
        template_override: Template name to use instead of settings default
        page_rotation: Target page /Rotate value (0, 90, 180 or 270); the
            stamp image is pre-rotated so it displays upright.
        stretch_to_rect: Stretch the stamp background to fill the target
            rectangle instead of preserving its aspect ratio. Used when
            replacing the appearance of an existing field.

    Returns:
        TextStampStyle if visible signature, None otherwise
    """
    if not appearance.visible:
        return None

    rotation = _normalize_page_rotation(page_rotation)

    # Import here to avoid circular imports and allow lazy loading
    from pyhanko import stamp
    from pyhanko.pdf_utils import images

    # Explicit override wins; otherwise the resolved appearance owns the
    # template selection (never global settings).
    if template_override is not None:
        template_name = template_override
    else:
        template_name = getattr(appearance, "template", "") or ""
    if not isinstance(template_name, str):
        template_name = ""

    has_template = bool(template_name)

    if has_template:
        stamp_image = render_template_stamp_image(
            template_name,
            signer_name,
            input_path,
            appearance,
            organization=organization,
        )
        if stamp_image is not None:
            try:
                rotated_image = _rotate_stamp_image_for_page(stamp_image, rotation)
                bg_layout = create_stretch_layout(rotation, stretch_fill=stretch_to_rect)
                return stamp.TextStampStyle(
                    stamp_text="",
                    background=images.PdfImage(rotated_image),
                    background_opacity=1.0,  # Full opacity for crisp image
                    background_layout=bg_layout,
                    border_width=0,  # No additional border
                )
            except Exception as e:
                logger.warning(f"Failed to use template stamp: {e}, falling back to text")
        # If template fails, fall through to text-only (NOT QR manual)

    # If QR is enabled and no template is used, generate composed stamp image.
    # Template QR layers are rendered above; templates without a QR layer can
    # receive an overlay inside render_template_stamp_image().
    if not has_template and appearance.qr_enabled and input_path:
        stamp_image_path = None
        try:
            from pdfsigner.core.stamp.qr_generator import QRData, calculate_document_hash
            from pdfsigner.core.stamp.stamp_composer import compose_stamp_with_qr

            # Calculate document hash
            doc_hash = calculate_document_hash(input_path)

            # Get signer name (fallback to generic)
            name = signer_name or "Digital Signature"

            # Create QR data
            qr_data = QRData(
                document_hash=doc_hash,
                signer_name=name,
            )

            width_px, height_px = _stamp_pixel_dimensions(
                appearance.width_mm,
                appearance.height_mm,
            )
            # Compose stamp with QR using the configured appearance dimensions.
            stamp_image_path = compose_stamp_with_qr(
                signer_name=name,
                timestamp=datetime.now(UTC),
                qr_data=qr_data,
                width_px=width_px,
                height_px=height_px,
                qr_position=appearance.qr_position,
            )

            logger.debug(f"Generated QR stamp: {stamp_image_path}")

            bg_layout = create_stretch_layout(rotation, stretch_fill=stretch_to_rect)
            with Image.open(stamp_image_path) as qr_image:
                composed_image = qr_image.convert("RGB").copy()
            Path(stamp_image_path).unlink(missing_ok=True)
            stamp_image_path = None
            if rotation:
                composed_image = _rotate_stamp_image_for_page(composed_image, rotation)
            background = images.PdfImage(composed_image)
            return stamp.TextStampStyle(
                stamp_text="",
                background=background,
                background_opacity=1.0,
                background_layout=bg_layout,
                border_width=0,
            )

        except Exception as e:
            logger.warning(f"Could not generate QR stamp: {e}, falling back to text")
        finally:
            if stamp_image_path is not None:
                Path(stamp_image_path).unlink(missing_ok=True)

    # Standard text-only stamp
    text_parts = []

    if appearance.show_name:
        text_parts.append("Signed by: %(signer)s")

    if appearance.show_date:
        text_parts.append("Date: %(ts)s")

    # If no parts configured, use default
    if not text_parts:
        text_parts = ["Digitally signed"]

    stamp_text = "\n".join(text_parts)

    # Build stamp style
    style_kwargs = {"stamp_text": stamp_text}

    # Add background image if configured
    if appearance.image_path and appearance.image_path.exists():
        try:
            style_kwargs["background"] = images.PdfImage(str(appearance.image_path))
            logger.debug(f"Using stamp background: {appearance.image_path}")
        except Exception as e:
            logger.warning(f"Could not load stamp image: {e}")

    base_style = stamp.TextStampStyle(**style_kwargs)

    if rotation:
        raster = _rasterize_text_stamp_style(
            base_style,
            appearance.width_mm,
            appearance.height_mm,
            signer_name,
        )
        if raster is not None:
            rotated_image = _rotate_stamp_image_for_page(raster, rotation)
            return stamp.TextStampStyle(
                stamp_text="",
                background=images.PdfImage(rotated_image),
                background_opacity=1.0,
                background_layout=create_stretch_layout(rotation, stretch_fill=stretch_to_rect),
                border_width=0,
            )
        logger.warning("Using unrotated text stamp because rasterization failed")

    return base_style
