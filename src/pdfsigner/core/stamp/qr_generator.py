"""
qr_generator.py - QR code generation for signature verification

Author: Homero Thompson del Lago del Terror

Generates QR codes containing the verifiable offline payload URI.
The legacy :class:`QRData` JSON model is kept only for backwards compatibility
with older callers/tests; signing and template rendering always use the
versioned payload from :mod:`pdfsigner.core.stamp.qr_payload`.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import UTC, datetime
from io import BytesIO
from pathlib import Path
from typing import Any

import qrcode
from loguru import logger
from PIL import Image

from pdfsigner.core.stamp.qr_payload import QRPayload
from pdfsigner.i18n import _

# At 300 DPI, one module below ~3 px (≈0.25 mm) becomes hard to scan reliably.
MIN_QR_MODULE_PX = 3.0


@dataclass
class QRData:
    """Legacy JSON payload helper (unverifiable; kept for compatibility)."""

    document_hash: str
    signer_name: str
    timestamp: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_json(self) -> str:
        """Serialize QR data to compact legacy JSON string."""
        data = {
            "hash": self.document_hash[:16] + "...",  # Truncated for QR size
            "signer": self.signer_name,
            "ts": self.timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
        }
        return json.dumps(data, separators=(",", ":"))


def calculate_document_hash(pdf_path: Path) -> str:
    """Calculate SHA-256 hash of PDF content.

    Args:
        pdf_path: Path to PDF file

    Returns:
        Hex-encoded SHA-256 hash
    """
    sha256 = hashlib.sha256()
    with open(pdf_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


def _qr_content(value: Any) -> str:
    """Return the string to encode in the QR image."""
    if isinstance(value, str):
        if not value:
            raise ValueError("QR payload cannot be empty")
        return value
    if isinstance(value, QRPayload):
        return value.to_uri()
    if isinstance(value, QRData):
        return value.to_json()
    to_uri = getattr(value, "to_uri", None)
    if callable(to_uri):
        rendered = to_uri()
        if isinstance(rendered, str) and rendered:
            return rendered
    to_json = getattr(value, "to_json", None)
    if callable(to_json):
        rendered = to_json()
        if isinstance(rendered, str) and rendered:
            return rendered
    raise TypeError(f"Unsupported QR content type: {type(value).__name__}")


def _build_qr(content: str, border: int = 1) -> qrcode.QRCode:
    qr = qrcode.QRCode(
        version=None,  # Auto-select smallest version that fits
        error_correction=qrcode.constants.ERROR_CORRECT_M,
        box_size=10,
        border=border,
    )
    qr.add_data(content)
    qr.make(fit=True)
    return qr


def qr_density_warning(
    content: Any,
    size_px: int,
    border: int = 1,
) -> str | None:
    """Return a localized warning when a QR image is too small/dense.

    ``size_px`` is the rendered square size of the QR image in pixels. The
    number of modules is derived from the payload so callers can check the
    effective density before placing the image in a stamp.
    """
    text = _qr_content(content)
    if isinstance(size_px, bool) or not isinstance(size_px, (int, float)) or size_px <= 0:
        return _("QR code size is invalid; use a positive pixel size.")
    qr = _build_qr(text, border=border)
    modules = len(qr.get_matrix())
    module_px = float(size_px) / modules
    if module_px < MIN_QR_MODULE_PX:
        return _(
            "QR code is too small or dense to scan reliably "
            "({modules} modules in {size} px; minimum {minimum:g} px per module)."
        ).format(modules=modules, size=int(size_px), minimum=MIN_QR_MODULE_PX)
    return None


def generate_qr_image(
    qr_data: QRData | QRPayload | str | None = None,
    size_px: int = 240,  # 60px * 4 for 300 DPI
    border: int = 1,
    *,
    payload: QRData | QRPayload | str | None = None,
) -> Image.Image:
    """
    Generate QR code image from a payload URI or legacy QR data.

    Args:
        qr_data: Payload string, :class:`QRPayload` or legacy :class:`QRData`
        size_px: Target size in pixels
        border: Border modules around QR

    Returns:
        PIL Image containing QR code
    """
    value = qr_data if qr_data is not None else payload
    if value is None:
        raise ValueError("QR payload is required")
    content = _qr_content(value)

    logger.debug(f"Generating QR with content length: {len(content)}")

    qr = _build_qr(content, border=border)
    modules = len(qr.get_matrix())
    if size_px > 0 and size_px / modules < MIN_QR_MODULE_PX:
        warning = qr_density_warning(content, size_px, border=border)
        if warning:
            logger.warning(warning)

    # Generate image
    img = qr.make_image(fill_color="black", back_color="white")

    # Convert to PIL Image and resize to target
    if hasattr(img, "get_image"):
        pil_img = img.get_image()
    else:
        pil_img = img

    # Resize to target size maintaining aspect ratio
    pil_img = pil_img.resize((size_px, size_px), Image.Resampling.LANCZOS)

    return pil_img


def generate_qr_bytes(
    qr_data: QRData | QRPayload | str | None = None,
    size_px: int = 150,
    *,
    payload: QRData | QRPayload | str | None = None,
) -> bytes:
    """
    Generate QR code as PNG bytes.

    Args:
        qr_data: Payload string, :class:`QRPayload` or legacy :class:`QRData`
        size_px: Target size in pixels

    Returns:
        PNG image bytes
    """
    img = generate_qr_image(qr_data if qr_data is not None else payload, size_px)
    buffer = BytesIO()
    img.save(buffer, format="PNG")
    return buffer.getvalue()
