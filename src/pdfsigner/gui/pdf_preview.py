"""Pure PDF preview rendering helpers (no Qt imports).

Page selection and rendering can run in worker threads without a display,
which keeps the placement preview responsive.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

import fitz

from pdfsigner.core.signer.signature_field import get_pages_to_sign
from pdfsigner.i18n import _


class PdfPreviewError(Exception):
    """Typed preview failure with a machine-readable ``kind``."""

    def __init__(self, kind: str, message: str = "") -> None:
        self.kind = kind
        super().__init__(message or kind)


@dataclass(frozen=True)
class RenderedPage:
    """Rendered RGB page pixels plus display-space dimensions."""

    page_index: int
    width_px: int
    height_px: int
    stride: int
    samples: bytes
    display_width: float
    display_height: float


def _open_pdf(pdf_path: Path, password: str | None = None) -> fitz.Document:
    """Open a PDF document, translating PyMuPDF errors to typed preview errors.

    When the document is encrypted, ``password`` is used to authenticate it.
    A missing password reports ``kind="encrypted"``; a supplied password that
    does not authenticate reports ``kind="password_incorrect"``.
    """
    path = Path(pdf_path)
    try:
        doc = fitz.open(path)
    except fitz.FileNotFoundError as exc:
        raise PdfPreviewError(
            "unreadable",
            _("PDF file could not be read: {}").format(path),
        ) from exc
    except OSError as exc:
        raise PdfPreviewError(
            "unreadable",
            _("PDF file could not be read: {}").format(path),
        ) from exc
    except (fitz.EmptyFileError, fitz.FileDataError) as exc:
        message = str(exc).lower()
        if "encrypt" in message or "password" in message:
            raise PdfPreviewError(
                "encrypted",
                _("PDF is encrypted: {}").format(path),
            ) from exc
        raise PdfPreviewError(
            "corrupt",
            _("PDF file is invalid or corrupt: {}").format(path),
        ) from exc
    except Exception as exc:
        message = str(exc).lower()
        if "encrypt" in message or "password" in message:
            kind = "encrypted"
        elif "format" in message or "pdf" in message or "data" in message:
            kind = "corrupt"
        else:
            kind = "unreadable"
        raise PdfPreviewError(
            kind,
            _("Could not open PDF file: {}").format(path),
        ) from exc
    try:
        _require_readable_document(doc, path, password)
    except Exception:
        doc.close()
        raise
    return doc


def _require_readable_document(
    doc: fitz.Document,
    pdf_path: Path,
    password: str | None = None,
) -> None:
    """Authenticate an encrypted document before accessing pages.

    The empty password is attempted automatically when no password is
    supplied so encrypted PDFs with an empty user password can be previewed.
    """
    if not getattr(doc, "needs_pass", False):
        return
    candidate = password if password is not None else ""
    try:
        authenticated = bool(doc.authenticate(candidate))
    except Exception:
        authenticated = False
    if authenticated:
        return
    if password is None:
        raise PdfPreviewError(
            "encrypted",
            _("PDF is encrypted: {}").format(pdf_path),
        )
    raise PdfPreviewError(
        "password_incorrect",
        _("Incorrect password for encrypted PDF: {}").format(pdf_path),
    )


def get_pdf_page_count(pdf_path: Path, password: str | None = None) -> int:
    """Return the number of pages in a PDF.

    Args:
        pdf_path: Path to the PDF document.
        password: Optional password for encrypted PDFs.

    Raises:
        PdfPreviewError: If the file is encrypted, the password is incorrect,
            or the file is corrupt/unreadable.
    """
    path = Path(pdf_path)
    doc = _open_pdf(path, password)
    try:
        _require_readable_document(doc, path, password)
        try:
            return int(doc.page_count)
        except Exception as exc:
            raise PdfPreviewError(
                "corrupt",
                _("Could not read PDF pages: {}").format(pdf_path),
            ) from exc
    finally:
        doc.close()


def determine_preview_page(
    pdf_path: Path, page_spec: str, password: str | None = None
) -> tuple[int, int]:
    """Determine the initial preview page for a page specification.

    Uses the same page selection semantics as signing via
    :func:`get_pages_to_sign`, returning the first selected page index
    (0-based) and the total page count. Invalid or empty specifications fall
    back to the last page.
    """
    total_pages = get_pdf_page_count(pdf_path, password=password)
    if total_pages <= 0:
        return 0, 0

    normalized_spec: int | str
    if isinstance(page_spec, str):
        normalized_spec = page_spec.strip().lower()
    else:
        normalized_spec = page_spec

    try:
        selected_pages = get_pages_to_sign(total_pages, normalized_spec)
    except Exception:
        selected_pages = []

    if not selected_pages:
        selected_pages = [total_pages - 1]

    page_index = int(selected_pages[0])
    page_index = max(0, min(page_index, total_pages - 1))
    return page_index, total_pages


def render_pdf_page(
    pdf_path: Path,
    page_index: int,
    max_width_px: int,
    max_height_px: int,
    password: str | None = None,
) -> RenderedPage:
    """Render a PDF page to RGB pixels fitted within the requested bounds.

    Args:
        pdf_path: Path to the PDF document.
        page_index: 0-based page index to render.
        max_width_px: Maximum output width in pixels (must be positive).
        max_height_px: Maximum output height in pixels (must be positive).
        password: Optional password for encrypted PDFs.

    Returns:
        A :class:`RenderedPage` with copied pixel bytes that remain valid after
        the document is closed.

    Raises:
        ValueError: If the maximum dimensions are not positive.
        PdfPreviewError: For encrypted, incorrect-password, corrupt, unreadable
            or out-of-range documents/pages.
    """
    if max_width_px <= 0 or max_height_px <= 0:
        raise ValueError("max_width_px and max_height_px must be positive")

    path = Path(pdf_path)
    doc = _open_pdf(path, password)
    try:
        _require_readable_document(doc, path, password)
        page_count = int(doc.page_count)
        if (
            not isinstance(page_index, int)
            or isinstance(page_index, bool)
            or page_index < 0
            or page_index >= page_count
        ):
            raise PdfPreviewError(
                "out_of_range",
                _("Page index {} is out of range for {} page(s)").format(page_index, page_count),
            )

        try:
            page = doc.load_page(page_index)
            rect = page.rect
            display_width = float(rect.width)
            display_height = float(rect.height)
            if display_width <= 0 or display_height <= 0:
                raise PdfPreviewError(
                    "corrupt",
                    _("Page {} has no visible area").format(page_index + 1),
                )

            scale = min(max_width_px / display_width, max_height_px / display_height)
            target_width = max(1, int(display_width * scale))
            target_height = max(1, int(display_height * scale))
            matrix = fitz.Matrix(
                target_width / display_width,
                target_height / display_height,
            )
            pix = page.get_pixmap(matrix=matrix, colorspace=fitz.csRGB, alpha=False)

            width_px = int(pix.width)
            height_px = int(pix.height)
            stride = int(pix.stride)
            samples = bytes(memoryview(pix.samples))
        except PdfPreviewError:
            raise
        except Exception as exc:
            raise PdfPreviewError(
                "corrupt",
                _("Could not render page {} of {}").format(page_index + 1, path),
            ) from exc

        return RenderedPage(
            page_index=page_index,
            width_px=width_px,
            height_px=height_px,
            stride=stride,
            samples=samples,
            display_width=display_width,
            display_height=display_height,
        )
    finally:
        doc.close()
