"""
test_stamp_simulator.py - Tests for StampSimulator (dry-run mode)

Author: Homero Thompson del Lago del Terror
"""

from pathlib import Path

import fitz
import pytest

from pdfsigner.core.mock.stamp_simulator import (
    get_stamp_rect,
    parse_page_spec,
)


class TestParsePageSpec:
    """Tests for parse_page_spec function."""

    def test_parse_last(self):
        """Test parsing 'last' page spec."""
        result = parse_page_spec("last", total_pages=5)
        assert result == [4]  # 0-indexed

    def test_parse_first(self):
        """Test parsing 'first' page spec."""
        result = parse_page_spec("first", total_pages=5)
        assert result == [0]

    def test_parse_all(self):
        """Test parsing 'all' page spec."""
        result = parse_page_spec("all", total_pages=5)
        assert result == [0, 1, 2, 3, 4]

    def test_parse_integer(self):
        """Test parsing integer page spec."""
        result = parse_page_spec(3, total_pages=5)
        assert result == [3]

    def test_parse_integer_exceeds_pages(self):
        """Test integer exceeding total pages."""
        result = parse_page_spec(10, total_pages=5)
        assert result == [4]  # Should clamp to last page

    def test_parse_single_number_string(self):
        """Test parsing single number as string."""
        result = parse_page_spec("3", total_pages=5)
        assert result == [2]  # 1-indexed to 0-indexed

    def test_parse_comma_separated(self):
        """Test parsing comma-separated list."""
        result = parse_page_spec("1,3,5", total_pages=5)
        assert result == [0, 2, 4]

    def test_parse_range(self):
        """Test parsing range specification."""
        result = parse_page_spec("2-4", total_pages=5)
        assert result == [1, 2, 3]

    def test_parse_invalid_returns_last(self):
        """Test invalid spec returns last page."""
        result = parse_page_spec("invalid", total_pages=5)
        assert result == [4]

    def test_parse_filters_out_of_range(self):
        """Test out of range pages are filtered."""
        result = parse_page_spec("1,10,20", total_pages=5)
        assert result == [0]  # Only page 1 is valid


class TestGetStampRect:
    """Tests for get_stamp_rect function."""

    def test_bottom_right_position(self):
        """Test bottom-right positioning."""
        rect = get_stamp_rect(
            page_width=612,
            page_height=792,
            position="bottom_right",
            stamp_width=140,
            stamp_height=50,
        )

        # Should be near bottom-right corner
        assert rect.x1 < 612  # Within page width
        assert rect.y1 < 792  # Within page height
        assert rect.x0 > 400  # In right half
        assert rect.y0 > 700  # Near bottom

    def test_bottom_left_position(self):
        """Test bottom-left positioning."""
        rect = get_stamp_rect(
            page_width=612,
            page_height=792,
            position="bottom_left",
            stamp_width=140,
            stamp_height=50,
        )

        # Should be near bottom-left corner
        assert rect.x0 < 100  # In left portion
        assert rect.y0 > 700  # Near bottom

    def test_top_right_position(self):
        """Test top-right positioning."""
        rect = get_stamp_rect(
            page_width=612,
            page_height=792,
            position="top_right",
            stamp_width=140,
            stamp_height=50,
        )

        # Should be near top-right corner
        assert rect.x0 > 400  # In right half
        assert rect.y0 < 100  # Near top

    def test_top_left_position(self):
        """Test top-left positioning."""
        rect = get_stamp_rect(
            page_width=612,
            page_height=792,
            position="top_left",
            stamp_width=140,
            stamp_height=50,
        )

        # Should be near top-left corner
        assert rect.x0 < 100  # In left portion
        assert rect.y0 < 100  # Near top

    def test_auto_position(self):
        """Test auto positioning defaults to bottom-right."""
        rect = get_stamp_rect(
            page_width=612,
            page_height=792,
            position="auto",
            stamp_width=140,
            stamp_height=50,
        )

        # Auto should default to bottom-right
        assert rect.x0 > 400
        assert rect.y0 > 700

    def test_stamp_dimensions(self):
        """Test stamp has correct dimensions."""
        rect = get_stamp_rect(
            page_width=612,
            page_height=792,
            position="bottom_right",
            stamp_width=140,
            stamp_height=50,
        )

        assert rect.width == 140
        assert rect.height == 50


class TestCreateDemoStampImage:
    """Tests for _create_demo_stamp_image function."""

    def test_creates_png_bytes_with_qr(self):
        """Test creates PNG bytes when QR is enabled."""
        import io
        from datetime import UTC, datetime

        from PIL import Image

        from pdfsigner.core.mock.stamp_simulator import (
            STAMP_HEIGHT_PX,
            STAMP_WIDTH_PX,
            _create_demo_stamp_image,
        )

        result = _create_demo_stamp_image(
            document_hash="a" * 64,
            timestamp=datetime.now(UTC),
            qr_enabled=True,
        )

        assert isinstance(result, bytes)
        # Verify it's a valid PNG
        img = Image.open(io.BytesIO(result))
        assert img.format == "PNG"
        assert img.size == (STAMP_WIDTH_PX, STAMP_HEIGHT_PX)

    def test_creates_smaller_image_without_qr(self):
        """Test creates smaller image when QR is disabled."""
        import io
        from datetime import UTC, datetime

        from PIL import Image

        from pdfsigner.core.mock.stamp_simulator import _create_demo_stamp_image

        result = _create_demo_stamp_image(
            document_hash="b" * 64,
            timestamp=datetime.now(UTC),
            qr_enabled=False,
        )

        img = Image.open(io.BytesIO(result))
        assert img.size == (380, 130)  # Smaller without QR (150 DPI)


class TestCalculateDemoHash:
    """Tests for _calculate_demo_hash function."""

    def test_calculates_sha256_hash(self):
        """Test calculates SHA-256 hash of file."""
        import tempfile

        from pdfsigner.core.mock.stamp_simulator import _calculate_demo_hash

        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            f.write(b"test content")
            f.flush()
            path = Path(f.name)

        result = _calculate_demo_hash(path)
        path.unlink()

        assert len(result) == 64  # SHA-256 hex is 64 chars
        assert result.isalnum()


class TestAddStampToPdf:
    """Tests for add_stamp_to_pdf function."""

    @pytest.fixture
    def sample_pdf(self):
        """Create a sample PDF for testing."""
        import tempfile

        doc = fitz.open()
        page = doc.new_page()
        page.insert_text((72, 72), "Test document")

        with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
            doc.save(f.name)
            doc.close()
            yield Path(f.name)

        Path(f.name).unlink(missing_ok=True)

    def test_adds_stamp_with_qr(self, sample_pdf):
        """Test adds stamp image with QR code."""
        import tempfile

        output = Path(tempfile.mktemp(suffix="_signed.pdf"))

        try:
            from pdfsigner.core.mock.stamp_simulator import add_stamp_to_pdf

            add_stamp_to_pdf(
                input_path=sample_pdf,
                output_path=output,
                visible=True,
                qr_enabled=True,
            )

            assert output.exists()

            # Verify image was inserted
            doc = fitz.open(str(output))
            images = doc[0].get_images()
            assert len(images) == 1

            # Verify dimensions (QR mode at 150 DPI)
            xref = images[0][0]
            img = doc.extract_image(xref)
            from pdfsigner.core.mock.stamp_simulator import (
                STAMP_HEIGHT_PX,
                STAMP_WIDTH_PX,
            )

            assert img["width"] == STAMP_WIDTH_PX
            assert img["height"] == STAMP_HEIGHT_PX
            doc.close()
        finally:
            output.unlink(missing_ok=True)

    def test_adds_stamp_without_qr(self, sample_pdf):
        """Test adds stamp image without QR code."""
        import tempfile

        output = Path(tempfile.mktemp(suffix="_signed.pdf"))

        try:
            from pdfsigner.core.mock.stamp_simulator import add_stamp_to_pdf

            add_stamp_to_pdf(
                input_path=sample_pdf,
                output_path=output,
                visible=True,
                qr_enabled=False,
            )

            assert output.exists()

            # Verify image was inserted
            doc = fitz.open(str(output))
            images = doc[0].get_images()
            assert len(images) == 1

            # Verify dimensions (no QR, 150 DPI)
            xref = images[0][0]
            img = doc.extract_image(xref)
            assert img["width"] == 380
            assert img["height"] == 130
            doc.close()
        finally:
            output.unlink(missing_ok=True)

    def test_invisible_signature_just_copies(self, sample_pdf):
        """Test invisible signature just copies file."""
        import tempfile

        output = Path(tempfile.mktemp(suffix="_signed.pdf"))

        try:
            from pdfsigner.core.mock.stamp_simulator import add_stamp_to_pdf

            add_stamp_to_pdf(
                input_path=sample_pdf,
                output_path=output,
                visible=False,
            )

            assert output.exists()

            # Should be a copy without images
            doc = fitz.open(str(output))
            images = doc[0].get_images()
            assert len(images) == 0
            doc.close()
        finally:
            output.unlink(missing_ok=True)

    def test_stamps_multiple_pages(self, sample_pdf):
        """Test stamps all pages when specified."""
        import tempfile

        # Create multi-page PDF
        doc = fitz.open()
        for i in range(3):
            page = doc.new_page()
            page.insert_text((72, 72), f"Page {i + 1}")

        multi_pdf = Path(tempfile.mktemp(suffix=".pdf"))
        doc.save(str(multi_pdf))
        doc.close()

        output = Path(tempfile.mktemp(suffix="_signed.pdf"))

        try:
            from pdfsigner.core.mock.stamp_simulator import add_stamp_to_pdf

            add_stamp_to_pdf(
                input_path=multi_pdf,
                output_path=output,
                page_spec="all",
                visible=True,
                qr_enabled=True,
            )

            doc = fitz.open(str(output))
            for i in range(3):
                images = doc[i].get_images()
                assert len(images) == 1, f"Page {i} should have stamp"
            doc.close()
        finally:
            multi_pdf.unlink(missing_ok=True)
            output.unlink(missing_ok=True)


class TestAddStampToPdfCustomAndTemplate:
    """Tests for custom placement, explicit size and template rendering."""

    @pytest.fixture
    def a4_pdf(self, temp_dir: Path) -> Path:
        pdf_path = temp_dir / "a4.pdf"
        doc = fitz.open()
        doc.new_page(width=595, height=842)
        doc.save(str(pdf_path))
        doc.close()
        return pdf_path

    @staticmethod
    def _image_rect_and_info(output_path: Path):
        doc = fitz.open(str(output_path))
        try:
            page = doc[0]
            page_rect = page.rect
            images = page.get_images(full=True)
            assert images
            xref = images[0][0]
            rect = page.get_image_rects(xref)[0]
            info = doc.extract_image(xref)
            return rect, info, page_rect
        finally:
            doc.close()

    @pytest.mark.parametrize(
        "qr_enabled,expected_size,expected_pt_size",
        [
            (False, (380, 130), (182, 63)),
            (True, (460, 170), (221, 82)),
        ],
    )
    def test_add_stamp_to_pdf_legacy_defaults_unchanged(
        self, a4_pdf: Path, qr_enabled: bool, expected_size: tuple[int, int], expected_pt_size
    ):
        output = a4_pdf.parent / f"legacy_{qr_enabled}.pdf"
        from pdfsigner.core.mock.stamp_simulator import add_stamp_to_pdf

        add_stamp_to_pdf(
            input_path=a4_pdf,
            output_path=output,
            page_spec="last",
            visible=True,
            position="bottom_right",
            qr_enabled=qr_enabled,
        )

        rect, info, page_rect = self._image_rect_and_info(output)
        assert (info["width"], info["height"]) == expected_size
        expected_rect = get_stamp_rect(
            page_rect.width,
            page_rect.height,
            "bottom_right",
            stamp_width=expected_pt_size[0],
            stamp_height=expected_pt_size[1],
        )
        assert (rect.x0, rect.y0, rect.x1, rect.y1) == pytest.approx(
            (expected_rect.x0, expected_rect.y0, expected_rect.x1, expected_rect.y1),
            abs=0.5,
        )

    def test_add_stamp_to_pdf_custom_position_explicit_size(self, a4_pdf: Path):
        from pdfsigner.core.mock.stamp_simulator import add_stamp_to_pdf
        from pdfsigner.core.pdf_analyzer.page_geometry import (
            CustomPosition,
            fit_stamp_in_box,
            resolve_custom_display_rect,
        )

        output = a4_pdf.parent / "custom_stamp.pdf"
        custom_position = CustomPosition(0.3, 0.4)
        add_stamp_to_pdf(
            input_path=a4_pdf,
            output_path=output,
            visible=True,
            custom_position=custom_position,
            stamp_width_pt=120,
            stamp_height_pt=60,
        )

        rect, info, page_rect = self._image_rect_and_info(output)
        field = resolve_custom_display_rect(
            custom_position,
            page_rect.width,
            page_rect.height,
            120,
            60,
        )
        fx0, fy0, fx1, fy1 = field
        x_off, y_off, width, height = fit_stamp_in_box(380, 130, fx1 - fx0, fy1 - fy0)
        expected = (fx0 + x_off, fy0 + y_off, fx0 + x_off + width, fy0 + y_off + height)
        assert (rect.x0, rect.y0, rect.x1, rect.y1) == pytest.approx(expected, abs=0.1)
        assert (info["width"], info["height"]) == (380, 130)

    def test_add_stamp_to_pdf_template_name_renders_template(self, a4_pdf: Path):
        from pdfsigner.core.mock.stamp_simulator import add_stamp_to_pdf
        from pdfsigner.core.signature import load_template
        from pdfsigner.core.signature.template_renderer import _mm_to_px

        output = a4_pdf.parent / "template_stamp.pdf"
        template = load_template("minimal")
        assert template is not None
        add_stamp_to_pdf(
            input_path=a4_pdf,
            output_path=output,
            visible=True,
            template_name="minimal",
        )

        rect, info, page_rect = self._image_rect_and_info(output)
        assert (info["width"], info["height"]) == (
            _mm_to_px(template.width_mm),
            _mm_to_px(template.height_mm),
        )
        expected_width = template.width_mm * 72 / 25.4
        expected_height = template.height_mm * 72 / 25.4
        assert rect.width == pytest.approx(expected_width, abs=0.2)
        assert rect.height == pytest.approx(expected_height, abs=0.2)

    def test_add_stamp_to_pdf_template_contained_in_explicit_box(self, a4_pdf: Path):
        from pdfsigner.core.mock.stamp_simulator import add_stamp_to_pdf
        from pdfsigner.core.pdf_analyzer.page_geometry import (
            CustomPosition,
            resolve_custom_display_rect,
        )

        output = a4_pdf.parent / "template_box.pdf"
        custom_position = CustomPosition(0.5, 0.5)
        add_stamp_to_pdf(
            input_path=a4_pdf,
            output_path=output,
            visible=True,
            custom_position=custom_position,
            stamp_width_pt=100,
            stamp_height_pt=60,
            template_name="minimal",
        )

        rect, _info, page_rect = self._image_rect_and_info(output)
        field = resolve_custom_display_rect(
            custom_position,
            page_rect.width,
            page_rect.height,
            100,
            60,
        )
        # minimal is 60x12 mm: contained in 100x60 pt, anchored bottom-left.
        assert rect.width == pytest.approx(100, abs=0.2)
        assert rect.height == pytest.approx(20, abs=0.2)
        assert rect.x0 == pytest.approx(field[0], abs=0.2)
        assert rect.y1 == pytest.approx(field[3], abs=0.2)


def test_add_stamp_to_pdf_custom_position_contains_demo_bitmap_bottom_left(
    temp_dir: Path,
):
    from pdfsigner.core.mock.stamp_simulator import add_stamp_to_pdf
    from pdfsigner.core.pdf_analyzer.page_geometry import (
        CustomPosition,
        fit_stamp_in_box,
        resolve_custom_display_rect,
    )

    a4_pdf = temp_dir / "a4.pdf"
    doc = fitz.open()
    doc.new_page(width=595, height=842)
    doc.save(str(a4_pdf))
    doc.close()

    output = temp_dir / "custom_stamp_contained.pdf"
    custom_position = CustomPosition(0.3, 0.4)
    add_stamp_to_pdf(
        input_path=a4_pdf,
        output_path=output,
        visible=True,
        custom_position=custom_position,
        stamp_width_pt=120,
        stamp_height_pt=60,
    )

    doc = fitz.open(str(output))
    try:
        page = doc[0]
        images = page.get_images(full=True)
        assert images
        xref = images[0][0]
        rect = page.get_image_rects(xref)[0]
        page_rect = page.rect
    finally:
        doc.close()

    field = resolve_custom_display_rect(
        custom_position,
        page_rect.width,
        page_rect.height,
        120,
        60,
    )
    fx0, fy0, fx1, fy1 = field
    x_off, y_off, width, height = fit_stamp_in_box(380, 130, fx1 - fx0, fy1 - fy0)
    expected = (fx0 + x_off, fy0 + y_off, fx0 + x_off + width, fy0 + y_off + height)
    assert (rect.x0, rect.y0, rect.x1, rect.y1) == pytest.approx(expected, abs=0.1)


class TestDryRunQRPayloads:
    @pytest.fixture
    def sample_pdf(self, tmp_path):
        doc = fitz.open()
        page = doc.new_page(width=595, height=842)
        page.insert_text((72, 72), "Dry-run QR document")
        path = tmp_path / "dry_qr.pdf"
        doc.save(str(path))
        doc.close()
        return path

    def test_dry_run_raw_qr_uses_verifiable_payload(self, sample_pdf, monkeypatch):
        from pdfsigner.core.mock import stamp_simulator

        calls: list[str] = []
        original = stamp_simulator.generate_qr_image

        def spy(data, *args, **kwargs):
            calls.append(data.to_uri() if hasattr(data, "to_uri") else str(data))
            return original(data, *args, **kwargs)

        monkeypatch.setattr(stamp_simulator, "generate_qr_image", spy)
        output = sample_pdf.parent / "dry_qr_out.pdf"
        stamp_simulator.add_stamp_to_pdf(
            input_path=sample_pdf,
            output_path=output,
            visible=True,
            qr_enabled=True,
            qr_position="right",
        )
        assert output.exists()
        assert calls and calls[0].startswith("pdfsigner://verify/1?")
        assert not calls[0].startswith("{")

    def test_dry_run_template_without_qr_overlays_when_enabled(self, sample_pdf, monkeypatch):
        from pdfsigner.core.mock import stamp_simulator
        from pdfsigner.core.stamp import qr_generator

        calls: list[str] = []
        original = qr_generator.generate_qr_image

        def spy(data, *args, **kwargs):
            calls.append(data.to_uri() if hasattr(data, "to_uri") else str(data))
            return original(data, *args, **kwargs)

        monkeypatch.setattr(qr_generator, "generate_qr_image", spy)
        output = sample_pdf.parent / "dry_template_qr_out.pdf"
        stamp_simulator.add_stamp_to_pdf(
            input_path=sample_pdf,
            output_path=output,
            visible=True,
            template_name="minimal",
            qr_enabled=True,
            qr_position="right",
        )
        assert output.exists()
        assert len(calls) == 1
        assert calls[0].startswith("pdfsigner://verify/1?")

    def test_dry_run_template_with_qr_layer_generates_payload_without_qr_flag(
        self, sample_pdf, monkeypatch
    ):
        from pdfsigner.core.mock import stamp_simulator
        from pdfsigner.core.stamp import qr_generator

        calls: list[str] = []
        original = qr_generator.generate_qr_image

        def spy(data, *args, **kwargs):
            calls.append(data.to_uri() if hasattr(data, "to_uri") else str(data))
            return original(data, *args, **kwargs)

        monkeypatch.setattr(qr_generator, "generate_qr_image", spy)
        output = sample_pdf.parent / "dry_template_with_qr_out.pdf"
        stamp_simulator.add_stamp_to_pdf(
            input_path=sample_pdf,
            output_path=output,
            visible=True,
            template_name="with_qr",
            qr_enabled=False,
        )
        assert output.exists()
        assert calls == [calls[0]]
        assert calls[0].startswith("pdfsigner://verify/1?")
