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
    from pdfsigner.core.stamp.qr_payload import QRPayload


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
    """Render a pyHanko stamp style to a transparent PIL image.

    The stamp style is rendered with pyHanko itself (same text box, colors,
    wrapping and border rules as the signed appearance), then rasterized
    read-only with PyMuPDF. The temporary PDF is built and written in memory
    by pyHanko; no PyMuPDF document is ever saved or written to disk.
    """
    try:
        import io

        import fitz
        from pyhanko.pdf_utils import generic
        from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
        from pyhanko.pdf_utils.layout import BoxConstraints
        from pyhanko.pdf_utils.writer import PdfFileWriter

        width_pt = float(width_mm) * 72.0 / 25.4
        height_pt = float(height_mm) * 72.0 / 25.4
        if not (width_pt > 0 and height_pt > 0):
            return None

        base_writer = PdfFileWriter()
        contents_ref = base_writer.add_object(generic.StreamObject(stream_data=b""))
        base_page = generic.DictionaryObject(
            {
                generic.pdf_name("/Type"): generic.pdf_name("/Page"),
                generic.pdf_name("/MediaBox"): generic.ArrayObject(
                    [
                        generic.NumberObject(0),
                        generic.NumberObject(0),
                        generic.NumberObject(width_pt),
                        generic.NumberObject(height_pt),
                    ]
                ),
                generic.pdf_name("/Resources"): generic.DictionaryObject(),
                generic.pdf_name("/Contents"): contents_ref,
            }
        )
        base_writer.insert_page(base_page)
        base_buffer = io.BytesIO()
        base_writer.write(base_buffer)

        writer = IncrementalPdfFileWriter(io.BytesIO(base_buffer.getvalue()), strict=False)
        timestamp_format = getattr(style, "timestamp_format", "%Y-%m-%d %H:%M:%S %Z")
        try:
            timestamp = datetime.now(UTC).strftime(timestamp_format)
        except ValueError:
            timestamp = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S %Z")
        text_params = {
            "signer": signer_name or "Digital Signature",
            "ts": timestamp,
        }
        stamp_obj = style.create_stamp(
            writer,
            BoxConstraints(width=width_pt, height=height_pt),
            text_params,
        )
        stamp_obj.apply(0, 0, 0)

        output = io.BytesIO()
        writer.write(output)
        scale = 300.0 / 72.0
        max_dimension_pt = max(width_pt, height_pt)
        if max_dimension_pt * scale > 2048.0:
            scale = 2048.0 / max_dimension_pt
        with fitz.open(stream=output.getvalue(), filetype="pdf") as rendered_doc:
            pixmap = rendered_doc[0].get_pixmap(
                matrix=fitz.Matrix(scale, scale),
                alpha=True,
            )
            if pixmap.n == 4:
                return Image.frombytes(
                    "RGBA",
                    (pixmap.width, pixmap.height),
                    pixmap.samples,
                )
            return Image.frombytes(
                "RGB",
                (pixmap.width, pixmap.height),
                pixmap.samples,
            )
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


def _template_qr_size_px(template: Template) -> int:
    """Return the rendered pixel size of a template's QR layer."""
    width_px = _mm_to_px(getattr(template, "width_mm", 60))
    height_px = _mm_to_px(getattr(template, "height_mm", 25))
    for layer in getattr(template, "layers", []) or []:
        if getattr(layer, "type", None) != "qr":
            continue
        layer_w = int((getattr(layer, "width", None) or 0) / 100 * width_px)
        layer_h = int((getattr(layer, "height", None) or 0) / 100 * height_px)
        if layer_w > 0 and layer_h > 0:
            return min(layer_w, layer_h)
        if layer_w > 0:
            return layer_w
        if layer_h > 0:
            return layer_h
        return min(width_px, height_px)
    return min(width_px, height_px)


def _append_qr_density_warning(
    warnings: list[str] | None,
    qr_payload: str | QRPayload | None,
    size_px: int,
) -> None:
    if warnings is None or qr_payload is None:
        return
    try:
        from pdfsigner.core.stamp.qr_generator import qr_density_warning

        warning = qr_density_warning(qr_payload, size_px)
    except Exception as exc:
        logger.debug(f"Could not evaluate QR density: {exc}")
        return
    if warning and warning not in warnings:
        warnings.append(warning)


def _generate_qr_image(
    input_path: Path | None,
    signer_name: str | None,
    qr_payload: str | QRPayload | None = None,
    *,
    size_px: int | None = None,
    warnings: list[str] | None = None,
) -> Image.Image | None:
    """Generate a QR image from the precomputed payload, or None on failure."""
    _ = (input_path, signer_name)
    if qr_payload is None:
        logger.debug("QR payload not available; skipping QR image generation")
        return None
    try:
        from pdfsigner.core.stamp.qr_generator import generate_qr_image

        if size_px is not None:
            _append_qr_density_warning(warnings, qr_payload, size_px)
        return generate_qr_image(qr_payload)
    except Exception as exc:
        logger.warning(f"Could not generate QR stamp image: {exc}")
        return None


def _overlay_qr_on_image(
    stamp_image: Image.Image,
    qr_image: Image.Image,
    qr_position: str = "left",
    *,
    qr_payload: str | QRPayload | None = None,
    warnings: list[str] | None = None,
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
    _append_qr_density_warning(warnings, qr_payload, qr_size)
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
    qr_payload: str | QRPayload | None = None,
    warnings: list[str] | None = None,
) -> Image.Image:
    """Overlay a QR code on templates without a QR layer when enabled."""
    if _template_has_qr_layer(template):
        return stamp_image
    if not getattr(appearance, "qr_enabled", False):
        return stamp_image
    base = stamp_image.convert("RGBA")
    width, height = base.size
    if width > 0 and height > 0:
        padding = max(1, int(min(width, height) * 0.05))
        available_height = max(1, height - 2 * padding)
        available_width = max(1, int(width * 0.45))
        overlay_size = max(1, min(available_height, available_width))
    else:
        overlay_size = 1
    qr_image = _generate_qr_image(
        input_path,
        signer_name,
        qr_payload,
        size_px=overlay_size,
        warnings=warnings,
    )
    if qr_image is None:
        return stamp_image
    return _overlay_qr_on_image(
        stamp_image,
        qr_image,
        getattr(appearance, "qr_position", "left"),
        qr_payload=qr_payload,
        warnings=warnings,
    )


def _prepare_template_stamp(
    template_name: str,
    signer_name: str | None,
    input_path: Path | None,
    organization: str | None,
    qr_payload: str | QRPayload | None = None,
    warnings: list[str] | None = None,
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
        _generate_qr_image(
            input_path,
            signer_name,
            qr_payload,
            size_px=_template_qr_size_px(template),
            warnings=warnings,
        )
        if _template_has_qr_layer(template)
        else None
    )

    templates_dir = get_builtin_templates_dir()
    return template, variables, templates_dir, qr_image


def render_template_stamp_image(
    template_name: str,
    signer_name: str | None,
    input_path: Path | None,
    appearance: SignatureAppearance,
    organization: str | None = None,
    qr_payload: str | QRPayload | None = None,
    warnings: list[str] | None = None,
) -> Image.Image | None:
    """Render a signature stamp template directly to an RGB PIL image.

    Args:
        template_name: Name of template to use
        signer_name: Certificate CN for {signer_name} variable
        input_path: Original PDF path (kept for call compatibility)
        appearance: Signature appearance config
        organization: Organization from certificate for {org} variable
        qr_payload: Precomputed verifiable QR payload for template QR layers
        warnings: Optional list collecting non-fatal QR density warnings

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
            qr_payload=qr_payload,
            warnings=warnings,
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
            qr_payload=qr_payload,
            warnings=warnings,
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
    qr_payload: str | QRPayload | None = None,
    warnings: list[str] | None = None,
) -> Path | None:
    """Render a signature stamp using a template to a temporary PNG path.

    Kept for callers that need an image path; signing uses
    :func:`render_template_stamp_image` directly without temp files.

    Args:
        template_name: Name of template to use
        signer_name: Certificate CN for {signer_name} variable
        input_path: Original PDF path (kept for call compatibility)
        appearance: Signature appearance config
        organization: Organization from certificate for {org} variable
        qr_payload: Precomputed verifiable QR payload for template QR layers
        warnings: Optional list collecting non-fatal QR density warnings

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
            qr_payload=qr_payload,
            warnings=warnings,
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
            and qr_payload is not None
        ):
            base_size = _template_qr_size_px(template)
            qr_image_overlay = _generate_qr_image(
                input_path,
                signer_name,
                qr_payload,
                size_px=base_size,
                warnings=warnings,
            )
            if qr_image_overlay is not None:
                with Image.open(stamp_path) as base_image:
                    overlaid = _overlay_qr_on_image(
                        base_image,
                        qr_image_overlay,
                        getattr(appearance, "qr_position", "left"),
                        qr_payload=qr_payload,
                        warnings=warnings,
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
    qr_payload: str | QRPayload | None = None,
    warnings: list[str] | None = None,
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
        qr_payload=qr_payload,
        warnings=warnings,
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
    qr_payload: str | QRPayload | None = None,
    warnings: list[str] | None = None,
) -> Path | None:
    """Render a non-template stamp image to a temporary PNG path."""
    image = render_raw_stamp_image(
        appearance,
        input_path=input_path,
        signer_name=signer_name,
        organization=organization,
        qr_payload=qr_payload,
        warnings=warnings,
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
    qr_payload: str | QRPayload | None = None,
    warnings: list[str] | None = None,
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
        qr_payload=qr_payload,
        warnings=warnings,
    )
    if style is None:
        return None

    background = getattr(style, "background", None)
    background_image = getattr(background, "image", None) if background is not None else None
    stamp_text = getattr(style, "stamp_text", "")
    if (
        not stamp_text
        and isinstance(background_image, Image.Image)
        and not getattr(style, "border_width", 0)
        and getattr(style, "background_opacity", 1.0) == 1.0
    ):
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
    if raster.mode in ("RGBA", "LA"):
        return raster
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
    qr_payload: str | QRPayload | None = None,
    warnings: list[str] | None = None,
):
    """
    Build the visual stamp style for visible signatures.

    Args:
        appearance: Signature appearance configuration
        input_path: Path to PDF (kept for call compatibility)
        signer_name: Name of signer from certificate (for stamp text)
        organization: Organization name from certificate (for {org} variable)
        template_override: Template name to use instead of settings default
        page_rotation: Target page /Rotate value (0, 90, 180 or 270); the
            stamp image is pre-rotated so it displays upright.
        stretch_to_rect: Stretch the stamp background to fill the target
            rectangle instead of preserving its aspect ratio. Used when
            replacing the appearance of an existing field.
        qr_payload: Precomputed verifiable QR payload shared by all visual
            copies and the signed page appearance.
        warnings: Optional list collecting non-fatal QR density warnings.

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
            qr_payload=qr_payload,
            warnings=warnings,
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
    if not has_template and appearance.qr_enabled and qr_payload is not None:
        stamp_image_path = None
        try:
            from pdfsigner.core.stamp.stamp_composer import compose_stamp_with_qr

            # Get signer name (fallback to generic)
            name = signer_name or "Digital Signature"

            width_px, height_px = _stamp_pixel_dimensions(
                appearance.width_mm,
                appearance.height_mm,
            )
            # Compose stamp with QR using the configured appearance dimensions.
            stamp_image_path = compose_stamp_with_qr(
                signer_name=name,
                timestamp=datetime.now(UTC),
                qr_payload=qr_payload,
                width_px=width_px,
                height_px=height_px,
                qr_position=appearance.qr_position,
                warnings=warnings,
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
