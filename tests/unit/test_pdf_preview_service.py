"""Tests for the pure PDF preview rendering service."""

from pathlib import Path

import fitz
import pytest

from pdfsigner.gui.pdf_preview import (
    PdfPreviewError,
    RenderedPage,
    determine_preview_page,
    get_pdf_page_count,
    render_pdf_page,
)

USER_PASSWORD = "user-password"  # noqa: S105
OWNER_PASSWORD = "owner-password"  # noqa: S105
WRONG_PASSWORD = "wrong-password"  # noqa: S105


def _create_pdf(path: Path, pages: int = 3, width: float = 400, height: float = 600) -> Path:
    doc = fitz.open()
    for index in range(pages):
        page = doc.new_page(width=width, height=height)
        page.insert_text((72, 72), f"Page {index + 1}")
    doc.save(path)
    doc.close()
    return path


def _create_rotated_pdf(path: Path, rotation: int = 90) -> Path:
    doc = fitz.open()
    page = doc.new_page(width=400, height=600)
    page.insert_text((72, 72), "Rotated page")
    page.set_rotation(rotation)
    doc.save(path)
    doc.close()
    return path


def _create_encrypted_pdf(
    path: Path,
    *,
    owner_pw: str = "owner-password",
    user_pw: str = "user-password",
) -> Path:
    doc = fitz.open()
    page = doc.new_page(width=400, height=600)
    page.insert_text((72, 72), "Secret")
    doc.save(
        path,
        encryption=fitz.PDF_ENCRYPT_AES_256,
        owner_pw=owner_pw,
        user_pw=user_pw,
    )
    doc.close()
    return path


class TestDeterminePreviewPage:
    def test_determine_preview_page_last_first_all_custom_range_and_invalid(
        self, tmp_path: Path
    ) -> None:
        pdf_path = _create_pdf(tmp_path / "multi.pdf")

        assert get_pdf_page_count(pdf_path) == 3
        assert determine_preview_page(pdf_path, "last") == (2, 3)
        assert determine_preview_page(pdf_path, "first") == (0, 3)
        assert determine_preview_page(pdf_path, "all") == (0, 3)
        assert determine_preview_page(pdf_path, "2") == (1, 3)
        assert determine_preview_page(pdf_path, "1,3") == (0, 3)
        assert determine_preview_page(pdf_path, "bad") == (2, 3)
        assert determine_preview_page(pdf_path, "") == (2, 3)
        assert determine_preview_page(pdf_path, "3-2") == (2, 3)
        assert determine_preview_page(pdf_path, "99") == (2, 3)

    def test_determine_preview_page_clamps_out_of_range_spec(self, tmp_path: Path) -> None:
        pdf_path = _create_pdf(tmp_path / "single.pdf", pages=1)

        assert determine_preview_page(pdf_path, "last") == (0, 1)
        assert determine_preview_page(pdf_path, "first") == (0, 1)
        assert determine_preview_page(pdf_path, "bad") == (0, 1)


class TestRenderPdfPage:
    def test_render_pdf_page_returns_rgb_bytes_with_stride_and_display_size(
        self, tmp_path: Path
    ) -> None:
        pdf_path = _create_pdf(tmp_path / "multi.pdf")

        rendered = render_pdf_page(pdf_path, 1, max_width_px=300, max_height_px=300)

        assert isinstance(rendered, RenderedPage)
        assert rendered.page_index == 1
        assert isinstance(rendered.samples, bytes)
        assert rendered.samples
        assert len(rendered.samples) == rendered.stride * rendered.height_px
        assert rendered.width_px > 0
        assert rendered.height_px > 0
        assert rendered.width_px <= 300
        assert rendered.height_px <= 300
        assert rendered.display_width > 0
        assert rendered.display_height > 0
        assert rendered.display_width == pytest.approx(400.0)
        assert rendered.display_height == pytest.approx(600.0)
        assert rendered.stride >= rendered.width_px * 3

    def test_render_pdf_page_respects_max_bounds(self, tmp_path: Path) -> None:
        pdf_path = _create_pdf(tmp_path / "multi.pdf")

        wide = render_pdf_page(pdf_path, 0, max_width_px=200, max_height_px=1000)
        tall = render_pdf_page(pdf_path, 0, max_width_px=1000, max_height_px=150)

        assert wide.width_px <= 200
        assert wide.height_px <= 1000
        assert wide.width_px == 200
        assert wide.height_px == 300
        assert tall.width_px <= 1000
        assert tall.height_px <= 150
        assert tall.height_px == 150
        assert tall.width_px == 100

    def test_render_pdf_page_rotation_swaps_display_dimensions(self, tmp_path: Path) -> None:
        pdf_path = _create_rotated_pdf(tmp_path / "rotated.pdf", rotation=90)

        rendered = render_pdf_page(pdf_path, 0, max_width_px=600, max_height_px=600)

        assert rendered.display_width > rendered.display_height
        assert rendered.display_width == pytest.approx(600.0)
        assert rendered.display_height == pytest.approx(400.0)
        assert rendered.width_px > rendered.height_px
        assert len(rendered.samples) == rendered.stride * rendered.height_px

    def test_render_pdf_page_encrypted_raises_typed_error(self, tmp_path: Path) -> None:
        pdf_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf")

        with pytest.raises(PdfPreviewError) as exc_info:
            render_pdf_page(pdf_path, 0, max_width_px=300, max_height_px=300)

        assert exc_info.value.kind == "encrypted"

        with pytest.raises(PdfPreviewError) as count_exc:
            get_pdf_page_count(pdf_path)
        assert count_exc.value.kind == "encrypted"

    def test_encrypted_pdf_preview_accepts_user_and_owner_passwords(self, tmp_path: Path) -> None:
        pdf_path = _create_encrypted_pdf(tmp_path / "protected.pdf")

        assert get_pdf_page_count(pdf_path, password=USER_PASSWORD) == 1
        assert get_pdf_page_count(pdf_path, password=OWNER_PASSWORD) == 1
        assert determine_preview_page(pdf_path, "last", password=USER_PASSWORD) == (0, 1)
        rendered = render_pdf_page(
            pdf_path,
            0,
            max_width_px=300,
            max_height_px=300,
            password=USER_PASSWORD,
        )
        assert rendered.page_index == 0
        assert rendered.width_px > 0
        assert rendered.height_px > 0
        assert rendered.samples

    def test_encrypted_pdf_preview_wrong_password_is_password_incorrect(
        self, tmp_path: Path
    ) -> None:
        pdf_path = _create_encrypted_pdf(tmp_path / "protected.pdf")

        with pytest.raises(PdfPreviewError) as count_exc:
            get_pdf_page_count(pdf_path, password=WRONG_PASSWORD)
        assert count_exc.value.kind == "password_incorrect"

        with pytest.raises(PdfPreviewError) as determine_exc:
            determine_preview_page(pdf_path, "last", password=WRONG_PASSWORD)
        assert determine_exc.value.kind == "password_incorrect"

        with pytest.raises(PdfPreviewError) as render_exc:
            render_pdf_page(
                pdf_path,
                0,
                max_width_px=300,
                max_height_px=300,
                password=WRONG_PASSWORD,
            )
        assert render_exc.value.kind == "password_incorrect"

    def test_encrypted_pdf_with_empty_user_password_previews_without_password(
        self, tmp_path: Path
    ) -> None:
        pdf_path = _create_encrypted_pdf(
            tmp_path / "empty-user.pdf",
            owner_pw="owner-password",
            user_pw="",
        )

        assert get_pdf_page_count(pdf_path) == 1
        assert get_pdf_page_count(pdf_path, password="") == 1
        rendered = render_pdf_page(pdf_path, 0, max_width_px=200, max_height_px=200)
        assert rendered.page_index == 0
        # PyMuPDF opens empty-user-password PDFs without needing a password,
        # so preview remains available regardless of any supplied hint.
        assert (
            render_pdf_page(
                pdf_path,
                0,
                max_width_px=200,
                max_height_px=200,
                password=WRONG_PASSWORD,
            ).page_index
            == 0
        )

    def test_render_pdf_page_corrupt_file_raises_typed_error(self, tmp_path: Path) -> None:
        pdf_path = tmp_path / "corrupt.pdf"
        pdf_path.write_bytes(b"this is definitely not a PDF document")

        with pytest.raises(PdfPreviewError) as exc_info:
            render_pdf_page(pdf_path, 0, max_width_px=300, max_height_px=300)

        assert exc_info.value.kind == "corrupt"
        assert exc_info.value.__cause__ is not None

    def test_render_pdf_page_missing_file_raises_unreadable_error(self, tmp_path: Path) -> None:
        pdf_path = tmp_path / "missing.pdf"

        with pytest.raises(PdfPreviewError) as exc_info:
            render_pdf_page(pdf_path, 0, max_width_px=300, max_height_px=300)

        assert exc_info.value.kind == "unreadable"
        assert exc_info.value.__cause__ is not None

    def test_render_pdf_page_out_of_range_raises_typed_error(self, tmp_path: Path) -> None:
        pdf_path = _create_pdf(tmp_path / "multi.pdf")

        for bad_index in (-1, 3, 99):
            with pytest.raises(PdfPreviewError) as exc_info:
                render_pdf_page(pdf_path, bad_index, max_width_px=300, max_height_px=300)
            assert exc_info.value.kind == "out_of_range"

    def test_render_pdf_page_rejects_non_positive_bounds(self, tmp_path: Path) -> None:
        pdf_path = _create_pdf(tmp_path / "multi.pdf")

        with pytest.raises(ValueError):
            render_pdf_page(pdf_path, 0, max_width_px=0, max_height_px=300)
        with pytest.raises(ValueError):
            render_pdf_page(pdf_path, 0, max_width_px=300, max_height_px=-1)
