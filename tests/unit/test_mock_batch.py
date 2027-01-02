"""
test_mock_batch.py - Tests for MockBatchManager (dry-run mode)

Author: Homero Thompson del Lago del Terror
"""

from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import fitz
import pytest

from pdfsigner.core.mock.mock_batch import MockBatchManager
from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    fit_stamp_in_box,
    resolve_custom_display_rect,
)
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signature import load_template
from pdfsigner.core.signature.template_renderer import _mm_to_px
from pdfsigner.core.signer.pdf_signer import SignatureAppearance

MM_TO_PT = 72 / 25.4


@pytest.fixture(autouse=True)
def _isolated_signature_template(monkeypatch):
    """Keep mock tests independent of the user's config.toml template."""
    monkeypatch.setattr(
        "pdfsigner.config.settings.get_settings",
        lambda: SimpleNamespace(signature_template=""),
    )


def _create_pdf(path: Path, width: float = 595, height: float = 842) -> Path:
    doc = fitz.open()
    doc.new_page(width=width, height=height)
    doc.save(str(path))
    doc.close()
    return path


def _first_image_rect_and_info(output_path: Path, page_index: int = 0):
    with fitz.open(str(output_path)) as doc:
        page = doc[page_index]
        page_rect = page.rect
        images = page.get_images(full=True)
        assert images, "Expected an embedded stamp image"
        xref = images[0][0]
        rect = page.get_image_rects(xref)[0]
        info = doc.extract_image(xref)
        return rect, info, page_rect


class TestMockBatchManager:
    """Tests for MockBatchManager class."""

    @pytest.fixture
    def mock_batch_manager(self):
        """Create MockBatchManager instance."""
        return MockBatchManager()

    def test_initialization(self, mock_batch_manager):
        """Test MockBatchManager initialization."""
        assert mock_batch_manager is not None

    def test_has_sign_batch_method(self, mock_batch_manager):
        """Test MockBatchManager has sign_batch method."""
        assert hasattr(mock_batch_manager, "sign_batch")
        assert callable(mock_batch_manager.sign_batch)

    def test_sign_batch_with_single_file(self, mock_batch_manager, sample_pdf: Path):
        """Test sign_batch with single file."""
        result = mock_batch_manager.sign_batch(
            files=[sample_pdf],
            pin="1234",
            visible=False,
        )

        # Should return a result object
        assert result is not None

    def test_sign_batch_with_visible_stamp(self, mock_batch_manager, sample_pdf: Path):
        """Test sign_batch with visible stamp option."""
        result = mock_batch_manager.sign_batch(
            files=[sample_pdf],
            pin="1234",
            visible=True,
            page="last",
            position="bottom_right",
        )

        # Should complete without error
        assert result is not None

    def test_sign_batch_multiple_files(self, mock_batch_manager, temp_dir: Path):
        """Test sign_batch with multiple files."""
        # Create multiple test PDFs
        pdf_content = b"""%PDF-1.4
1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj
2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj
3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >> endobj
xref
0 4
0000000000 65535 f
0000000009 00000 n
0000000058 00000 n
0000000115 00000 n
trailer << /Size 4 /Root 1 0 R >>
startxref
196
%%EOF"""

        input_files = []
        for i in range(3):
            pdf_path = temp_dir / f"test_{i}.pdf"
            pdf_path.write_bytes(pdf_content)
            input_files.append(pdf_path)

        # Sign all files
        result = mock_batch_manager.sign_batch(
            files=input_files,
            pin="1234",
            visible=False,
        )

        # Should process all files
        assert result is not None


class TestMockBatchCustomPositionAndTemplates:
    """Tests for custom position, template and delay parity in dry-run."""

    def test_mock_batch_custom_position_embeds_image_at_normalized_center(self, temp_dir: Path):
        pdf_path = _create_pdf(temp_dir / "a4.pdf", 595, 842)
        appearance = SignatureAppearance(
            visible=True,
            page="last",
            position_preference=PositionPreference.CUSTOM,
            custom_position=CustomPosition(0.25, 0.75),
            width_mm=50,
            height_mm=20,
        )
        manager = MockBatchManager()

        result = manager.sign_batch(
            pdf_files=[pdf_path],
            appearance=appearance,
            delay=0,
        )

        assert result.all_successful
        output_path = result.results[0].output_path
        assert output_path is not None and output_path.exists()
        rect, _info, page_rect = _first_image_rect_and_info(output_path)

        field = resolve_custom_display_rect(
            CustomPosition(0.25, 0.75),
            page_rect.width,
            page_rect.height,
            50 * MM_TO_PT,
            20 * MM_TO_PT,
        )
        fx0, fy0, fx1, fy1 = field
        x_off, y_off, width, height = fit_stamp_in_box(380, 130, fx1 - fx0, fy1 - fy0)
        expected = (
            fx0 + x_off,
            fy0 + y_off,
            fx0 + x_off + width,
            fy0 + y_off + height,
        )
        assert (rect.x0, rect.y0, rect.x1, rect.y1) == pytest.approx(expected, abs=0.1)
        assert (fx0 + fx1) / 2 / page_rect.width == pytest.approx(0.25, abs=1e-3)
        assert (fy0 + fy1) / 2 / page_rect.height == pytest.approx(0.75, abs=1e-3)

    def test_mock_batch_custom_position_clamps_to_page_edge_and_scales_oversized(
        self, temp_dir: Path
    ):
        pdf_path = _create_pdf(temp_dir / "a4.pdf", 595, 842)

        edge_appearance = SignatureAppearance(
            visible=True,
            position_preference=PositionPreference.CUSTOM,
            custom_position=CustomPosition(1.0, 0.0),
            width_mm=50,
            height_mm=20,
        )
        manager = MockBatchManager()
        edge_result = manager.sign_batch(
            pdf_files=[pdf_path],
            appearance=edge_appearance,
            delay=0,
        )
        assert edge_result.all_successful
        edge_rect, _info, page_rect = _first_image_rect_and_info(edge_result.results[0].output_path)
        edge_field = resolve_custom_display_rect(
            CustomPosition(1.0, 0.0),
            page_rect.width,
            page_rect.height,
            50 * MM_TO_PT,
            20 * MM_TO_PT,
        )
        fx0, fy0, fx1, fy1 = edge_field
        x_off, y_off, width, height = fit_stamp_in_box(380, 130, fx1 - fx0, fy1 - fy0)
        expected_edge = (
            fx0 + x_off,
            fy0 + y_off,
            fx0 + x_off + width,
            fy0 + y_off + height,
        )
        assert (
            edge_rect.x0,
            edge_rect.y0,
            edge_rect.x1,
            edge_rect.y1,
        ) == pytest.approx(expected_edge, abs=0.1)
        assert edge_rect.x1 == pytest.approx(page_rect.width, abs=0.1)
        assert edge_field[1] == pytest.approx(0.0, abs=0.1)

        oversized_path = _create_pdf(temp_dir / "oversized.pdf", 595, 842)
        oversized_appearance = SignatureAppearance(
            visible=True,
            position_preference=PositionPreference.CUSTOM,
            custom_position=CustomPosition(0.5, 0.5),
            width_mm=1000,
            height_mm=500,
        )
        oversized_result = manager.sign_batch(
            pdf_files=[oversized_path],
            appearance=oversized_appearance,
            delay=0,
        )
        assert oversized_result.all_successful
        oversized_rect, _info, page_rect = _first_image_rect_and_info(
            oversized_result.results[0].output_path
        )
        oversized_field = resolve_custom_display_rect(
            CustomPosition(0.5, 0.5),
            page_rect.width,
            page_rect.height,
            1000 * MM_TO_PT,
            500 * MM_TO_PT,
        )
        fx0, fy0, fx1, fy1 = oversized_field
        x_off, y_off, width, height = fit_stamp_in_box(380, 130, fx1 - fx0, fy1 - fy0)
        expected_oversized = (
            fx0 + x_off,
            fy0 + y_off,
            fx0 + x_off + width,
            fy0 + y_off + height,
        )
        assert (
            oversized_rect.x0,
            oversized_rect.y0,
            oversized_rect.x1,
            oversized_rect.y1,
        ) == pytest.approx(expected_oversized, abs=0.1)
        assert oversized_rect.x0 >= -0.1
        assert oversized_rect.y0 >= -0.1
        assert oversized_rect.x1 <= page_rect.width + 0.1
        assert oversized_rect.y1 <= page_rect.height + 0.1
        assert oversized_rect.width / oversized_rect.height == pytest.approx(380 / 130, rel=0.01)
        assert oversized_rect.width == pytest.approx(page_rect.width, abs=0.2)

    @pytest.mark.parametrize("template_name", ["minimal", "corporate"])
    def test_mock_batch_template_override_renders_template_not_demo(
        self, temp_dir: Path, template_name: str
    ):
        pdf_path = _create_pdf(temp_dir / f"{template_name}.pdf", 595, 842)
        appearance = SignatureAppearance(
            visible=True,
            page="last",
            position_preference=PositionPreference.BOTTOM_RIGHT,
        )
        manager = MockBatchManager()

        result = manager.sign_batch(
            pdf_files=[pdf_path],
            appearance=appearance,
            template_override=template_name,
            delay=0,
        )

        assert result.all_successful
        output_path = result.results[0].output_path
        assert output_path is not None and output_path.exists()
        template = load_template(template_name)
        assert template is not None
        rect, info, _page_rect = _first_image_rect_and_info(output_path)
        assert (info["width"], info["height"]) == (
            _mm_to_px(template.width_mm),
            _mm_to_px(template.height_mm),
        )
        assert rect.width / rect.height == pytest.approx(
            template.width_mm / template.height_mm, rel=0.02
        )

    def test_mock_batch_template_uses_settings_when_override_absent(
        self, temp_dir: Path, monkeypatch
    ):
        pdf_path = _create_pdf(temp_dir / "settings_template.pdf", 595, 842)
        monkeypatch.setattr(
            "pdfsigner.config.settings.get_settings",
            lambda: SimpleNamespace(signature_template="minimal"),
        )
        manager = MockBatchManager()

        result = manager.sign_batch(
            files=[pdf_path],
            visible=True,
            page="last",
            position="bottom_right",
            delay=0,
        )

        assert result.all_successful
        template = load_template("minimal")
        assert template is not None
        _rect, info, _page_rect = _first_image_rect_and_info(result.results[0].output_path)
        assert (info["width"], info["height"]) == (
            _mm_to_px(template.width_mm),
            _mm_to_px(template.height_mm),
        )

    def test_mock_batch_delay_injectable(self, sample_pdf: Path, monkeypatch):
        sleeps: list[float] = []
        monkeypatch.setattr(
            "pdfsigner.core.mock.mock_batch.time.sleep",
            lambda seconds: sleeps.append(seconds),
        )

        manager = MockBatchManager(delay=0.25)
        result = manager.sign_batch(files=[sample_pdf], visible=False)
        assert result.all_successful
        assert sleeps == [0.25]

        sleeps.clear()
        result = manager.sign_batch(files=[sample_pdf], visible=False, delay=0)
        assert result.all_successful
        assert sleeps == []

    def test_mock_batch_invisible_copy_unchanged(self, temp_dir: Path):
        pdf_path = _create_pdf(temp_dir / "invisible.pdf", 595, 842)
        original_bytes = pdf_path.read_bytes()
        appearance = SignatureAppearance(visible=False)
        manager = MockBatchManager()

        result = manager.sign_batch(
            pdf_files=[pdf_path],
            appearance=appearance,
            template_override="minimal",
            delay=0,
        )

        assert result.all_successful
        output_path = result.results[0].output_path
        assert output_path is not None and output_path.exists()
        assert output_path.read_bytes() == original_bytes
        with fitz.open(str(output_path)) as doc:
            assert doc[0].get_images() == []

    def test_mock_batch_magicmock_appearance_new_attributes_ignored(self, temp_dir: Path):
        pdf_path = _create_pdf(temp_dir / "magicmock.pdf", 595, 842)
        appearance = MagicMock()
        appearance.visible = True
        appearance.page = "last"
        appearance.position_preference = PositionPreference.BOTTOM_RIGHT

        manager = MockBatchManager()
        result = manager.sign_batch(
            pdf_files=[pdf_path],
            appearance=appearance,
            delay=0,
        )

        assert result.all_successful
        output_path = result.results[0].output_path
        assert output_path is not None and output_path.exists()


class TestMockBatchSafeOutputs:
    """Tests for dry-run output collision handling and final-compatible kwargs."""

    def test_accepts_final_compatible_kwargs(self, sample_pdf: Path):
        manager = MockBatchManager()
        result = manager.sign_batch(
            files=[sample_pdf],
            visible=False,
            field_name="Signature1",
            passwords={sample_pdf: "secret"},
            overwrite=False,
            delay=0,
        )
        assert result.all_successful

    def test_accepts_output_dir_embed_ltv_and_future_kwargs(self, tmp_path: Path):
        pdf = _create_pdf(tmp_path / "dry-out-dir.pdf", 595, 842)
        original = pdf.read_bytes()
        out_dir = tmp_path / "out" / "nested"
        manager = MockBatchManager()
        result = manager.sign_batch(
            files=[pdf],
            visible=False,
            output_dir=out_dir,
            embed_ltv=False,
            add_archive_ts=True,
            tsa_url="https://8.8.8.8/tsr",
            future_parity_option=True,
            delay=0,
        )

        assert result.all_successful
        output = out_dir / "dry-out-dir_signed.pdf"
        assert output.exists()
        assert output.read_bytes() == original
        assert not (tmp_path / "dry-out-dir_signed.pdf").exists()

    def test_field_name_missing_is_accepted_in_dry_run(self, tmp_path: Path):
        pdf = _create_pdf(tmp_path / "dry-field.pdf")
        manager = MockBatchManager(delay=0)
        result = manager.sign_batch(
            files=[pdf],
            visible=False,
            field_name="MissingField",
            passwords={},
            overwrite=False,
        )
        assert result.all_successful is True
        assert result.successful == 1
        assert result.failed == 0
        assert (tmp_path / "dry-field_signed.pdf").exists()

    def test_collision_creates_numbered_copy_and_preserves_existing(self, temp_dir: Path):
        pdf = _create_pdf(temp_dir / "report.pdf")
        existing = temp_dir / "report_signed.pdf"
        existing.write_bytes(b"existing signed")
        manager = MockBatchManager()

        result = manager.sign_batch(
            pdf_files=[pdf],
            appearance=SignatureAppearance(visible=False),
            delay=0,
        )

        assert result.all_successful
        output = result.results[0].output_path
        assert output == temp_dir / "report_signed (2).pdf"
        assert existing.read_bytes() == b"existing signed"
        assert output is not None and output.exists()
        assert not list(temp_dir.glob(".*.tmp.*"))

    def test_overwrite_replaces_existing(self, temp_dir: Path):
        pdf = _create_pdf(temp_dir / "report.pdf")
        existing = temp_dir / "report_signed.pdf"
        existing.write_bytes(b"old invalid content")
        manager = MockBatchManager()

        result = manager.sign_batch(
            pdf_files=[pdf],
            appearance=SignatureAppearance(visible=False),
            overwrite=True,
            delay=0,
        )

        assert result.all_successful
        assert result.results[0].output_path == existing
        assert existing.read_bytes() == pdf.read_bytes()

    def test_uses_settings_suffix_and_overwrite(self, temp_dir: Path, monkeypatch):
        pdf = _create_pdf(temp_dir / "report.pdf")
        existing = temp_dir / "report_final.pdf"
        existing.write_bytes(b"old")
        monkeypatch.setattr(
            "pdfsigner.config.settings.get_settings",
            lambda: SimpleNamespace(output_suffix="_final", output_overwrite=False),
        )
        manager = MockBatchManager()

        result = manager.sign_batch(
            pdf_files=[pdf],
            appearance=SignatureAppearance(visible=False),
            delay=0,
        )

        assert result.all_successful
        assert result.results[0].output_path == temp_dir / "report_final (2).pdf"
        assert existing.read_bytes() == b"old"

    def test_failure_preserves_existing_and_cleans_up(self, temp_dir: Path):
        pdf = _create_pdf(temp_dir / "report.pdf")
        existing = temp_dir / "report_signed.pdf"
        existing.write_bytes(b"existing")
        manager = MockBatchManager()

        with pytest.MonkeyPatch.context() as mp:
            mp.setattr(
                "pdfsigner.core.mock.mock_batch.add_stamp_to_pdf",
                lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("stamp failed")),
            )
            result = manager.sign_batch(
                pdf_files=[pdf],
                appearance=SignatureAppearance(visible=True),
                overwrite=True,
                delay=0,
            )

        assert not result.all_successful
        assert existing.read_bytes() == b"existing"
        assert not list(temp_dir.glob(".*.tmp.*"))
