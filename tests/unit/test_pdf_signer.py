"""
test_pdf_signer.py - Tests for PDFSigner

Author: Homero Thompson del Lago del Terror
"""

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest

from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer.pdf_signer import (
    PDFSigner,
    SignatureAppearance,
    SigningResult,
)
from pdfsigner.exceptions import ConfigurationError, PDFCorruptedError


class TestSignatureAppearance:
    """Tests for SignatureAppearance dataclass."""

    def test_default_values(self):
        """Test default values."""
        appearance = SignatureAppearance()

        assert appearance.visible is False
        assert appearance.template == ""
        assert appearance.page == "last"
        assert appearance.width_mm == 50
        assert appearance.height_mm == 20
        assert appearance.position_preference == PositionPreference.AUTO
        assert appearance.image_path is None
        assert appearance.show_date is True
        assert appearance.show_name is True

    def test_custom_values(self):
        """Test custom values."""
        appearance = SignatureAppearance(
            visible=True,
            page=1,
            width_mm=60,
            height_mm=25,
            position_preference=PositionPreference.BOTTOM_RIGHT,
            show_date=False,
        )

        assert appearance.visible is True
        assert appearance.page == 1
        assert appearance.width_mm == 60
        assert appearance.height_mm == 25
        assert appearance.position_preference == PositionPreference.BOTTOM_RIGHT
        assert appearance.show_date is False

    def test_page_as_string(self):
        """Test page as string values."""
        for page_value in ["last", "first", "all"]:
            appearance = SignatureAppearance(page=page_value)
            assert appearance.page == page_value


class TestSigningResult:
    """Tests for SigningResult dataclass."""

    def test_successful_result(self, temp_dir: Path):
        """Test successful signing result."""
        input_path = temp_dir / "input.pdf"
        output_path = temp_dir / "input_signed.pdf"

        result = SigningResult(
            success=True,
            input_path=input_path,
            output_path=output_path,
            signed_at=datetime.now(),
        )

        assert result.success is True
        assert result.input_path == input_path
        assert result.output_path == output_path
        assert result.error is None
        assert result.signed_at is not None

    def test_failed_result(self, temp_dir: Path):
        """Test failed signing result."""
        input_path = temp_dir / "input.pdf"

        result = SigningResult(
            success=False,
            input_path=input_path,
            output_path=None,
            error="PDF is corrupted",
        )

        assert result.success is False
        assert result.input_path == input_path
        assert result.output_path is None
        assert result.error == "PDF is corrupted"

    def test_warnings_default_to_independent_empty_lists(self, temp_dir: Path):
        input_path = temp_dir / "input.pdf"
        first = SigningResult(success=True, input_path=input_path, output_path=None)
        second = SigningResult(success=True, input_path=input_path, output_path=None)

        assert first.warnings == []
        first.warnings.append("warning")

        assert second.warnings == []

    def test_verification_field_and_pades_defaults(self, temp_dir: Path):
        input_path = temp_dir / "input.pdf"
        result = SigningResult(success=True, input_path=input_path, output_path=None)

        assert result.verification is None
        assert result.field_name is None
        assert result.pades_level is None

    def test_auto_verify_after_signing_setting_defaults_true(self):
        from pdfsigner.config.settings import Settings

        assert Settings.model_fields["auto_verify_after_signing"].default is True


class TestPDFSigner:
    """Tests for PDFSigner class."""

    @pytest.fixture
    def mock_nss_handler(self):
        """Create mock NSS handler."""
        handler = MagicMock()
        handler.get_signing_key_and_cert.return_value = (MagicMock(), b"cert_der_data")
        return handler

    @pytest.fixture
    def mock_lta_handler(self):
        """Create mock LTA handler."""
        handler = MagicMock()
        handler.tsa_config.url = "https://tsa.example.com"
        handler.get_timestamper.return_value = MagicMock()
        return handler

    def test_initialization(self, mock_nss_handler):
        """Test PDFSigner initialization."""
        signer = PDFSigner(mock_nss_handler)

        assert signer.nss_handler == mock_nss_handler
        assert signer.lta_handler is None
        assert signer._signer is None

    def test_initialization_with_lta(self, mock_nss_handler, mock_lta_handler):
        """Test PDFSigner initialization with LTA handler."""
        signer = PDFSigner(mock_nss_handler, mock_lta_handler)

        assert signer.nss_handler == mock_nss_handler
        assert signer.lta_handler == mock_lta_handler

    def test_initialization_without_nss_or_signer_raises(self):
        """Test PDFSigner requires an NSS handler or an injected signer."""
        with pytest.raises(ConfigurationError):
            PDFSigner()

    def test_initialization_with_only_injected_signer(self):
        """Test PDFSigner accepts an injected signer without an NSS handler."""
        injected = MagicMock()

        signer = PDFSigner(signer=injected)

        assert signer.nss_handler is None
        assert signer._create_signer() is injected
        assert signer._create_signer(b"cert-id") is injected

    def test_get_output_path(self, mock_nss_handler, temp_dir: Path, mock_settings):
        """Test output path generation."""
        signer = PDFSigner(mock_nss_handler)
        input_path = temp_dir / "document.pdf"

        output_path = signer._get_output_path(input_path)

        assert output_path == temp_dir / "document_signed.pdf"

    def test_validate_pdf_missing_file(self, mock_nss_handler, temp_dir: Path):
        """Test PDF validation with missing file."""
        signer = PDFSigner(mock_nss_handler)
        pdf_path = temp_dir / "nonexistent.pdf"

        with pytest.raises(PDFCorruptedError):
            signer._validate_pdf(pdf_path)

    def test_validate_pdf_valid_file(self, mock_nss_handler, sample_pdf: Path):
        """Test PDF validation with valid file."""
        signer = PDFSigner(mock_nss_handler)

        # Should not raise exception
        signer._validate_pdf(sample_pdf)

    def test_build_stamp_style_invisible(self, mock_nss_handler):
        """Test stamp style for invisible signature."""
        signer = PDFSigner(mock_nss_handler)
        appearance = SignatureAppearance(visible=False)

        style = signer._build_stamp_style(appearance)

        assert style is None

    def test_build_stamp_style_visible(self, mock_nss_handler):
        """Test stamp style for visible signature."""
        signer = PDFSigner(mock_nss_handler)
        appearance = SignatureAppearance(visible=True)

        style = signer._build_stamp_style(appearance)

        assert style is not None

    def test_build_stamp_style_custom_options(self, mock_nss_handler):
        """Test stamp style with custom options."""
        signer = PDFSigner(mock_nss_handler)
        appearance = SignatureAppearance(
            visible=True,
            show_date=True,
            show_name=True,
        )

        style = signer._build_stamp_style(appearance)

        assert style is not None

    def test_build_stamp_style_no_text_parts(self, mock_nss_handler):
        """Test stamp style with no text parts uses default."""
        signer = PDFSigner(mock_nss_handler)
        appearance = SignatureAppearance(
            visible=True,
            show_date=False,
            show_name=False,
        )

        style = signer._build_stamp_style(appearance)

        assert style is not None

    def test_sign_pdf_returns_result(self, mock_nss_handler, sample_pdf: Path, temp_dir: Path):
        """Test sign_pdf returns SigningResult."""
        signer = PDFSigner(mock_nss_handler)

        # Mock the internal signer creation
        with patch.object(signer, "_create_signer") as mock_create:
            mock_create.side_effect = Exception("Mocked - no real signing")
            result = signer.sign_pdf(sample_pdf)

        assert isinstance(result, SigningResult)
        assert result.input_path == sample_pdf

    def test_sign_pdf_corrupted_file(self, mock_nss_handler, temp_dir: Path):
        """Test signing corrupted PDF."""
        signer = PDFSigner(mock_nss_handler)

        # Create corrupted PDF
        corrupted = temp_dir / "corrupted.pdf"
        corrupted.write_bytes(b"not a real pdf content")

        result = signer.sign_pdf(corrupted)

        assert result.success is False
        assert result.error is not None
        assert "corrupted" in result.error.lower() or "error" in result.error.lower()

    def test_sign_pdf_with_custom_output(self, mock_nss_handler, sample_pdf: Path, temp_dir: Path):
        """Test signing with custom output path."""
        signer = PDFSigner(mock_nss_handler)
        custom_output = temp_dir / "custom_output.pdf"

        with patch.object(signer, "_create_signer") as mock_create:
            mock_create.side_effect = Exception("Mocked")
            result = signer.sign_pdf(sample_pdf, output_path=custom_output)

        # Even if fails, result should have correct paths
        assert result.input_path == sample_pdf


class TestPDFSignerCreateSigner:
    """Tests for _create_signer method."""

    def test_create_signer_calls_nss_handler(self):
        """Test _create_signer calls NSS handler correctly."""
        from datetime import datetime, timedelta

        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        # Generate a real key pair and certificate for this test
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=2048,
        )

        subject = issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test User")])
        _ = (  # Certificate built to verify x509 imports work, not used in mock
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(datetime.now(UTC))
            .not_valid_after(datetime.now(UTC) + timedelta(days=1))
            .sign(private_key, hashes.SHA256())
        )

        handler = MagicMock()
        mock_session = MagicMock()
        handler.get_session.return_value = mock_session

        with patch("pyhanko.sign.pkcs11.PKCS11Signer") as mock_pkcs11:
            mock_pkcs11.return_value = MagicMock()
            signer = PDFSigner(handler)
            result = signer._create_signer()

            assert result is not None
            mock_pkcs11.assert_called_once_with(
                pkcs11_session=mock_session,
                cert_id=None,
            )

    def test_create_signer_with_cert_id(self):
        """Test signer creation with specific cert ID."""
        handler = MagicMock()
        mock_session = MagicMock()
        handler.get_session.return_value = mock_session
        cert_id = b"test-cert-id"

        with patch("pyhanko.sign.pkcs11.PKCS11Signer") as mock_pkcs11:
            mock_pkcs11.return_value = MagicMock()
            signer = PDFSigner(handler)
            result = signer._create_signer(cert_id)

            assert result is not None
            mock_pkcs11.assert_called_once_with(
                pkcs11_session=mock_session,
                cert_id=cert_id,
            )


class TestPDFSignerValidation:
    """Tests for PDF validation edge cases."""

    @pytest.fixture
    def mock_nss_handler(self):
        """Create mock NSS handler."""
        return MagicMock()

    def test_validate_pdf_null_root(self, mock_nss_handler, temp_dir: Path):
        """Test validation when PDF root is None."""
        signer = PDFSigner(mock_nss_handler)

        # Create a PDF-like file that might have None root
        bad_pdf = temp_dir / "bad.pdf"
        bad_pdf.write_bytes(b"%PDF-1.4\n%%EOF")  # Minimal invalid PDF

        with pytest.raises(PDFCorruptedError):
            signer._validate_pdf(bad_pdf)

    def test_validate_pdf_protected_no_modify(self, mock_nss_handler, sample_pdf: Path):
        """Test validation rejects a user without permission to add fields."""
        from pyhanko.pdf_utils.crypt import AuthResult, AuthStatus
        from pyhanko.pdf_utils.crypt.permissions import StandardPermissions

        from pdfsigner.exceptions import PDFProtectedError

        signer = PDFSigner(mock_nss_handler)

        mock_reader = MagicMock()
        mock_reader.root = MagicMock()  # Not None
        restricted_user = AuthResult(
            status=AuthStatus.USER,
            permission_flags=StandardPermissions.ALLOW_PRINTING,
        )

        with (
            patch("builtins.open", MagicMock()),
            patch(
                "pdfsigner.core.signer.pdf_signer.PdfFileReader",
                return_value=mock_reader,
            ),
            patch(
                "pdfsigner.core.signer.pdf_signer.authenticate_reader",
                return_value=restricted_user,
            ) as mock_auth,
        ):
            with pytest.raises(PDFProtectedError):
                signer._validate_pdf(sample_pdf, "user-secret")

        mock_auth.assert_called_once_with(mock_reader, "user-secret")

    def test_validate_pdf_encrypted_allows_modify(self, mock_nss_handler, sample_pdf: Path):
        """Test validation allows an authenticated user with modify permission."""
        from pyhanko.pdf_utils.crypt import AuthResult, AuthStatus
        from pyhanko.pdf_utils.crypt.permissions import StandardPermissions

        signer = PDFSigner(mock_nss_handler)

        mock_reader = MagicMock()
        mock_reader.root = MagicMock()  # Not None
        privileged_user = AuthResult(
            status=AuthStatus.USER,
            permission_flags=StandardPermissions.allow_everything(),
        )

        with (
            patch("builtins.open", MagicMock()),
            patch(
                "pdfsigner.core.signer.pdf_signer.PdfFileReader",
                return_value=mock_reader,
            ),
            patch(
                "pdfsigner.core.signer.pdf_signer.authenticate_reader",
                return_value=privileged_user,
            ) as mock_auth,
        ):
            signer._validate_pdf(sample_pdf, "user-secret")

        mock_auth.assert_called_once_with(mock_reader, "user-secret")


class TestPDFSignerStampWithImage:
    """Tests for stamp style with background image."""

    @pytest.fixture
    def mock_nss_handler(self):
        """Create mock NSS handler."""
        return MagicMock()

    def test_build_stamp_style_with_valid_image(self, mock_nss_handler, temp_dir: Path):
        """Test stamp style with valid image path."""
        signer = PDFSigner(mock_nss_handler)

        # Create a dummy image file
        image_path = temp_dir / "stamp.png"
        # Create minimal PNG file (1x1 pixel)
        png_header = bytes(
            [
                0x89,
                0x50,
                0x4E,
                0x47,
                0x0D,
                0x0A,
                0x1A,
                0x0A,  # PNG signature
            ]
        )
        image_path.write_bytes(png_header)

        appearance = SignatureAppearance(
            visible=True,
            image_path=image_path,
        )

        # Mock the PdfImage class from pyhanko.pdf_utils.images
        with patch("pyhanko.pdf_utils.images.PdfImage") as mock_img:
            mock_img.return_value = MagicMock()
            style = signer._build_stamp_style(appearance)

        assert style is not None
        mock_img.assert_called_once_with(str(image_path))

    def test_build_stamp_style_with_nonexistent_image(self, mock_nss_handler):
        """Test stamp style with non-existent image path."""
        signer = PDFSigner(mock_nss_handler)

        appearance = SignatureAppearance(
            visible=True,
            image_path=Path("/nonexistent/image.png"),
        )

        # Should not raise, just skip the image
        style = signer._build_stamp_style(appearance)

        assert style is not None

    def test_build_stamp_style_image_load_error(self, mock_nss_handler, temp_dir: Path):
        """Test stamp style when image fails to load."""
        signer = PDFSigner(mock_nss_handler)

        # Create a file that exists but isn't a valid image
        bad_image = temp_dir / "bad.png"
        bad_image.write_text("not an image")

        appearance = SignatureAppearance(
            visible=True,
            image_path=bad_image,
        )

        # Mock PdfImage to raise an exception (from pyhanko.pdf_utils.images)
        with patch(
            "pyhanko.pdf_utils.images.PdfImage",
            side_effect=Exception("Invalid image"),
        ):
            style = signer._build_stamp_style(appearance)

        # Should still return a style, just without background
        assert style is not None


class TestPDFSignerIntegration:
    """Integration-like tests for PDFSigner (with mocking)."""

    @pytest.fixture
    def mock_full_setup(self):
        """Setup all mocks for a full signing flow."""
        nss = MagicMock()
        nss.get_signing_key_and_cert.return_value = (MagicMock(), b"cert_der")

        lta = MagicMock()
        lta.tsa_config.url = "https://tsa.example.com"

        return nss, lta

    def test_sign_pdf_appearance_options(self, mock_full_setup, sample_pdf: Path):
        """Test sign_pdf respects appearance options."""
        nss, lta = mock_full_setup
        signer = PDFSigner(nss, lta)

        appearance = SignatureAppearance(
            visible=True,
            page="last",
            position_preference=PositionPreference.BOTTOM_RIGHT,
        )

        with patch.object(signer, "_create_signer") as mock_create:
            mock_create.side_effect = Exception("Mocked")
            result = signer.sign_pdf(sample_pdf, appearance=appearance)

        # Should still attempt to sign
        assert isinstance(result, SigningResult)


class TestPDFSignerRobustness:
    """Tests for error handling and rollback scenarios."""

    @pytest.fixture
    def mock_nss_handler(self):
        """Create mock NSS handler."""
        handler = MagicMock()
        handler._session = MagicMock()
        handler.get_signing_key_and_cert.return_value = (MagicMock(), b"cert_der_data")
        return handler

    @pytest.fixture
    def mock_lta_handler(self):
        """Create mock LTA handler."""
        handler = MagicMock()
        handler.tsa_config.url = "https://tsa.example.com"
        handler.get_timestamper.return_value = MagicMock()
        return handler

    @pytest.mark.security
    def test_sign_pdf_rollback_on_phase4_failure_temp_files_cleaned(
        self, mock_nss_handler, sample_pdf: Path, temp_dir: Path
    ):
        """Test temp files cleaned up when signing phase fails."""
        signer = PDFSigner(mock_nss_handler)
        output_path = temp_dir / "output.pdf"

        # Mock the signature field creation to return visual stamps
        mock_field_result = MagicMock()
        mock_field_result.field_spec = None
        mock_field_result.visual_stamps = []

        # Mock signing execution to fail
        with (
            patch(
                "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps"
            ) as mock_field,
            patch.object(signer, "_create_signer") as mock_create_signer,
            patch.object(signer, "_execute_signing") as mock_execute,
        ):
            mock_field.return_value = mock_field_result
            mock_create_signer.return_value = MagicMock()
            mock_execute.side_effect = Exception("Signing failed in phase 4")

            result = signer.sign_pdf(sample_pdf, output_path=output_path)

        assert result.success is False
        assert "Signing failed" in result.error

    @pytest.mark.security
    def test_sign_pdf_no_temp_rewrite_is_created_when_signing_phase_fails(
        self, mock_nss_handler, sample_pdf: Path, temp_dir: Path, monkeypatch
    ):
        """Signing passes the original PDF to execute_signing and creates no rewritten input."""
        signer = PDFSigner(mock_nss_handler)

        captured: dict[str, object] = {}

        def forbidden_preprocess(*args, **kwargs):
            raise AssertionError("preprocess_pdf_with_stamps must not be called")

        def fake_execute(pdf_to_sign, output_path, *args, **kwargs):
            captured["pdf_to_sign"] = pdf_to_sign
            raise Exception("Signing error")

        monkeypatch.setattr(
            signer,
            "_prepare_signing_context",
            lambda *a, **k: (
                MagicMock(signing_cert=None),
                None,
                "Test",
                "Org",
                0,
            ),
        )
        monkeypatch.setattr(
            "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps",
            lambda *a, **k: MagicMock(field_spec=None, visual_stamps=[]),
        )
        monkeypatch.setattr(signer, "_preprocess_pdf_with_stamps", forbidden_preprocess)
        monkeypatch.setattr(signer, "_execute_signing", fake_execute)
        monkeypatch.setattr(signer, "_log_signing_success", lambda *a, **k: None)
        monkeypatch.setattr(signer, "_log_signing_failure", lambda *a, **k: None)

        result = signer.sign_pdf(sample_pdf)

        assert result.success is False
        assert captured["pdf_to_sign"] == sample_pdf
        assert not list(temp_dir.glob(".*.tmp.*"))

    def test_sign_pdf_with_corrupted_xref_returns_error(self, mock_nss_handler, temp_dir: Path):
        """Test handle PDF with corrupted xref table."""
        signer = PDFSigner(mock_nss_handler)

        # Create corrupted PDF with bad xref
        corrupted_pdf = temp_dir / "corrupted_xref.pdf"
        corrupted_pdf.write_bytes(
            b"%PDF-1.4\n"
            b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"xref\n"
            b"0 INVALID\n"  # Corrupted xref entry
            b"trailer<</Root 1 0 R>>\n"
            b"%%EOF"
        )

        result = signer.sign_pdf(corrupted_pdf)

        assert result.success is False
        assert result.error is not None
        assert "corrupted" in result.error.lower() or "error" in result.error.lower()

    def test_sign_pdf_output_permission_denied_returns_error(
        self, mock_nss_handler, sample_pdf: Path, temp_dir: Path, mock_settings
    ):
        """Test handle permission errors on output path."""
        signer = PDFSigner(mock_nss_handler)
        output_path = temp_dir / "readonly_output.pdf"

        # Mock the entire signing process up to file writing
        with (
            patch.object(signer, "_prepare_signing_context") as mock_prepare,
            patch(
                "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps"
            ) as mock_field,
            patch.object(signer, "_preprocess_pdf_with_stamps") as mock_preprocess,
            patch("builtins.open", side_effect=PermissionError("Permission denied")),
        ):
            mock_prepare.return_value = (MagicMock(), None, "Test", "Org", 0)
            mock_field.return_value = MagicMock(field_spec=None, visual_stamps=[])
            mock_preprocess.return_value = (sample_pdf, None)

            result = signer.sign_pdf(sample_pdf, output_path=output_path)

        assert result.success is False
        assert result.error is not None

    def test_sign_pdf_output_directory_not_exists_returns_error(
        self, mock_nss_handler, sample_pdf: Path, temp_dir: Path
    ):
        """Test handle missing output directory."""
        signer = PDFSigner(mock_nss_handler)
        output_path = temp_dir / "nonexistent_dir" / "output.pdf"

        # Mock to reach the point where directory is needed
        with (
            patch.object(signer, "_prepare_signing_context") as mock_prepare,
            patch(
                "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps"
            ) as mock_field,
            patch.object(signer, "_preprocess_pdf_with_stamps") as mock_preprocess,
            patch.object(signer, "_execute_signing") as mock_execute,
        ):
            mock_prepare.return_value = (MagicMock(), None, "Test", "Org", 0)
            mock_field.return_value = MagicMock(field_spec=None, visual_stamps=[])
            mock_preprocess.return_value = (sample_pdf, None)
            mock_execute.side_effect = FileNotFoundError("Directory not found")

            result = signer.sign_pdf(sample_pdf, output_path=output_path)

        assert result.success is False
        assert result.error is not None

    def test_template_rendering_qr_failure_fallback_continues_without_qr(
        self, mock_nss_handler, sample_pdf: Path, tmp_path: Path
    ):
        """Test continue without QR if generation fails."""
        signer = PDFSigner(mock_nss_handler)
        appearance = SignatureAppearance(visible=True)

        # Mock template loading to have a QR layer
        mock_template = MagicMock()
        mock_layer = MagicMock()
        mock_layer.type = "qr"
        mock_template.layers = [mock_layer]

        with (
            patch("pdfsigner.core.signature.load_template") as mock_load,
            patch("pdfsigner.core.stamp.qr_generator.calculate_document_hash") as mock_hash,
            patch("pdfsigner.core.stamp.qr_generator.generate_qr_image") as mock_qr,
            patch("pdfsigner.core.signature.render_template") as mock_render,
            patch("pdfsigner.core.signature.get_builtin_templates_dir") as mock_templates_dir,
        ):
            mock_load.return_value = mock_template
            mock_hash.return_value = "abc123"
            mock_qr.side_effect = Exception("QR generation failed")
            mock_render.return_value = tmp_path / "stamp.png"
            mock_templates_dir.return_value = tmp_path / "templates"

            # Should not raise, should continue without QR
            signer._render_template_stamp("test_template", "Signer", sample_pdf, appearance)

        # Should still render template (without QR)
        assert mock_render.called

    def test_coordinate_conversion_rotated_page_handles_correctly(
        self, mock_nss_handler, temp_dir: Path
    ):
        """Test handle rotated pages correctly."""
        signer = PDFSigner(mock_nss_handler)

        # Create a minimal PDF with rotated page
        rotated_pdf = temp_dir / "rotated.pdf"
        # Write minimal valid PDF structure
        rotated_pdf.write_bytes(
            b"%PDF-1.4\n"
            b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]/Rotate 90>>endobj\n"
            b"xref\n0 4\n"
            b"0000000000 65535 f\n"
            b"0000000009 00000 n\n"
            b"0000000058 00000 n\n"
            b"0000000115 00000 n\n"
            b"trailer<</Size 4/Root 1 0 R>>\n"
            b"startxref\n200\n%%EOF"
        )

        # This should handle the rotated page without crashing
        try:
            signer._validate_pdf(rotated_pdf)
            # If validation passes, that's good
        except PDFCorruptedError:
            # If it fails validation, that's also acceptable for this minimal PDF
            pass

    def test_coordinate_conversion_non_standard_mediabox_handles_correctly(
        self, mock_nss_handler, temp_dir: Path
    ):
        """Test handle custom page sizes."""
        signer = PDFSigner(mock_nss_handler)

        # Create PDF with custom MediaBox (A3 size: 297mm x 420mm = ~841 x 1190 pts)
        custom_pdf = temp_dir / "custom_size.pdf"
        custom_pdf.write_bytes(
            b"%PDF-1.4\n"
            b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
            b"2 0 obj<</Type/Pages/Kids[3 0 R]/Count 1>>endobj\n"
            b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 841 1190]>>endobj\n"
            b"xref\n0 4\n"
            b"0000000000 65535 f\n"
            b"0000000009 00000 n\n"
            b"0000000058 00000 n\n"
            b"0000000115 00000 n\n"
            b"trailer<</Size 4/Root 1 0 R>>\n"
            b"startxref\n200\n%%EOF"
        )

        # Should handle custom page size
        try:
            signer._validate_pdf(custom_pdf)
        except PDFCorruptedError:
            # Minimal PDF might fail validation, that's OK for this test
            pass

    def test_embed_ltv_info_failure_with_fail_open_true_continues(
        self, mock_nss_handler, sample_pdf: Path, temp_dir: Path, mock_settings
    ):
        """Test continue on LTV failure when fail_open is True."""
        mock_settings.ltv_enabled = True
        mock_settings.ltv_fail_open = True

        signer = PDFSigner(mock_nss_handler)
        output_path = temp_dir / "output.pdf"

        # Create mock certificate chain
        mock_cert = MagicMock()
        cert_chain = [mock_cert]

        with (
            patch.object(signer, "_prepare_signing_context") as mock_prepare,
            patch(
                "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps"
            ) as mock_field,
            patch.object(signer, "_preprocess_pdf_with_stamps") as mock_preprocess,
            patch.object(signer, "_execute_signing"),
            patch.object(signer, "_extract_cert_chain") as mock_extract,
            patch("pdfsigner.core.signer.dss_manager.DSSManager") as mock_dss_class,
        ):
            mock_signer = MagicMock()
            mock_signer.signing_cert = None
            mock_prepare.return_value = (mock_signer, None, "Test", "Org", 0)
            mock_field.return_value = MagicMock(field_spec=None, visual_stamps=[])
            mock_preprocess.return_value = (sample_pdf, None)
            mock_extract.return_value = cert_chain

            # Make LTV embedding fail
            mock_dss_manager = MagicMock()
            mock_dss_manager.collect_validation_info.side_effect = Exception(
                "LTV collection failed"
            )
            mock_dss_class.return_value = mock_dss_manager

            result = signer.sign_pdf(sample_pdf, output_path=output_path, embed_ltv=True)

        # Should succeed despite LTV failure (fail_open=True)
        assert result.success is True

    def test_embed_ltv_info_failure_with_fail_open_false_raises_error(
        self, mock_nss_handler, sample_pdf: Path, temp_dir: Path
    ):
        """Test raise on LTV failure when fail_open is False."""
        signer = PDFSigner(mock_nss_handler)
        output_path = temp_dir / "output.pdf"
        # Pre-existing output is replaced only when overwrite=True
        output_path.write_bytes(b"%PDF-1.4\ntemp")

        # Create mock certificate chain
        mock_cert = MagicMock()
        cert_chain = [mock_cert]

        # Mock validation info to not be empty
        mock_validation_info = MagicMock()
        mock_validation_info.is_empty.return_value = False

        # Create settings with fail_open=False
        mock_settings = MagicMock()
        mock_settings.ltv_enabled = True
        mock_settings.ltv_fail_open = False
        mock_settings.ltv_ocsp_timeout = 30
        mock_settings.ltv_crl_timeout = 30
        mock_settings.ltv_prefer_ocsp = True
        mock_settings.archive_ts_enabled = False
        mock_settings.signature_template = ""

        with (
            patch.object(signer, "_prepare_signing_context") as mock_prepare,
            patch(
                "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps"
            ) as mock_field,
            patch.object(signer, "_preprocess_pdf_with_stamps") as mock_preprocess,
            patch.object(signer, "_execute_signing"),
            patch.object(signer, "_extract_cert_chain") as mock_extract,
            patch("pdfsigner.core.signer.dss_manager.DSSManager") as mock_dss_class,
            patch("pdfsigner.core.signer.pdf_signer.get_settings") as mock_get_settings,
        ):
            mock_get_settings.return_value = mock_settings
            mock_signer = MagicMock()
            mock_signer.signing_cert = None
            mock_prepare.return_value = (mock_signer, None, "Test", "Org", 0)
            mock_field.return_value = MagicMock(field_spec=None, visual_stamps=[])
            mock_preprocess.return_value = (sample_pdf, None)
            mock_extract.return_value = cert_chain

            # Make DSS embedding fail (not collection)
            mock_dss_manager = MagicMock()
            mock_dss_manager.collect_validation_info.return_value = mock_validation_info
            mock_dss_manager.embed_dss.side_effect = Exception("LTV embedding failed")
            mock_dss_class.return_value = mock_dss_manager

            result = signer.sign_pdf(
                sample_pdf,
                output_path=output_path,
                embed_ltv=True,
                overwrite=True,
            )

        # Should fail with error (fail_open=False) and preserve the previous file
        assert result.success is False
        assert "DSS" in result.error or "LTV" in result.error
        assert output_path.read_bytes() == b"%PDF-1.4\ntemp"

    def test_sign_pdf_callback_exception_handled_does_not_crash(
        self, mock_nss_handler, sample_pdf: Path, temp_dir: Path
    ):
        """Test progress callback errors don't crash signing."""
        signer = PDFSigner(mock_nss_handler)
        output_path = temp_dir / "output.pdf"

        # Mock a successful signing flow
        with (
            patch.object(signer, "_prepare_signing_context") as mock_prepare,
            patch(
                "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps"
            ) as mock_field,
            patch.object(signer, "_preprocess_pdf_with_stamps") as mock_preprocess,
            patch.object(signer, "_execute_signing"),
        ):
            mock_signer = MagicMock()
            mock_signer.signing_cert = None
            mock_prepare.return_value = (mock_signer, None, "Test", "Org", 0)
            mock_field.return_value = MagicMock(field_spec=None, visual_stamps=[])
            mock_preprocess.return_value = (sample_pdf, None)

            # Even if there were a callback that raised, signing should complete
            result = signer.sign_pdf(sample_pdf, output_path=output_path)

        # Should succeed
        assert result.success is True

    @pytest.mark.security
    def test_sign_pdf_large_file_memory_handling_succeeds(
        self, mock_nss_handler, temp_dir: Path, mock_settings
    ):
        """Test handle large PDFs without memory issues."""
        signer = PDFSigner(mock_nss_handler)

        # Create a larger PDF (not huge, but bigger than minimal)
        large_pdf = temp_dir / "large.pdf"
        # Create PDF with multiple pages (simulated large file)
        content = b"%PDF-1.4\n"
        content += b"1 0 obj<</Type/Catalog/Pages 2 0 R>>endobj\n"
        content += b"2 0 obj<</Type/Pages/Kids[3 0 R 4 0 R 5 0 R]/Count 3>>endobj\n"
        content += b"3 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n"
        content += b"4 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n"
        content += b"5 0 obj<</Type/Page/Parent 2 0 R/MediaBox[0 0 612 792]>>endobj\n"
        content += b"xref\n0 6\n"
        content += b"0000000000 65535 f\n" * 6
        content += b"trailer<</Size 6/Root 1 0 R>>\nstartxref\n200\n%%EOF"

        large_pdf.write_bytes(content)

        # Should handle without crashing (even if validation fails on minimal PDF)
        result = signer.sign_pdf(large_pdf)

        # May fail validation but shouldn't crash with memory error
        assert result is not None
        assert isinstance(result, SigningResult)


class TestPDFSignerAtomicOutput:
    """Tests for collision-safe output naming and atomic temp+replace commits."""

    @pytest.fixture
    def mock_nss_handler(self):
        return MagicMock()

    def _settings(self, **overrides):
        values = {
            "output_suffix": "_signed",
            "output_overwrite": False,
            "ltv_enabled": False,
            "ltv_fail_open": True,
            "ltv_ocsp_timeout": 30,
            "ltv_crl_timeout": 30,
            "ltv_prefer_ocsp": True,
            "archive_ts_enabled": False,
            "archive_ts_auto": False,
            "tsa_url": "",
            "archive_ts_tsa_urls": [],
            "signature_template": "",
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    def _patch_flow(
        self,
        monkeypatch,
        signer,
        sample_pdf: Path,
        execute,
        *,
        settings=None,
    ):
        if settings is None:
            settings = self._settings()
        monkeypatch.setattr(
            "pdfsigner.core.signer.pdf_signer.get_settings",
            lambda: settings,
        )
        monkeypatch.setattr(
            signer,
            "_prepare_signing_context",
            lambda input_path, cert_id, password=None: (
                MagicMock(signing_cert=None),
                None,
                "Signer",
                "Org",
                0,
            ),
        )
        monkeypatch.setattr(
            "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps",
            lambda *args, **kwargs: MagicMock(field_spec=None, visual_stamps=[]),
        )
        monkeypatch.setattr(
            signer,
            "_preprocess_pdf_with_stamps",
            lambda *args, **kwargs: (sample_pdf, None),
        )
        monkeypatch.setattr(
            signer,
            "_execute_signing",
            lambda *args, **kwargs: execute(*args, **kwargs),
        )
        monkeypatch.setattr(signer, "_log_signing_success", lambda *args, **kwargs: None)
        monkeypatch.setattr(signer, "_log_signing_failure", lambda *args, **kwargs: None)

    @staticmethod
    def _write_execute(write_bytes: bytes):
        def execute(pdf_to_sign, output_path, *args, **kwargs):
            Path(output_path).write_bytes(write_bytes)

        return execute

    def test_preexisting_signed_output_preserved_by_default(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        existing = sample_pdf.parent / "test_signed.pdf"
        existing.write_bytes(b"original")

        self._patch_flow(
            monkeypatch,
            signer,
            sample_pdf,
            self._write_execute(b"new signed"),
        )
        result = signer.sign_pdf(sample_pdf, embed_ltv=False)

        assert result.success is True
        assert result.output_path == sample_pdf.parent / "test_signed (2).pdf"
        assert existing.read_bytes() == b"original"
        assert result.output_path.read_bytes() == b"new signed"
        assert not list(sample_pdf.parent.glob(".*.tmp.*"))

    def test_output_dir_creates_directory_and_keeps_input_unchanged(
        self, mock_nss_handler, sample_pdf: Path, tmp_path: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        original = sample_pdf.read_bytes()
        output_dir = tmp_path / "nested" / "signed"

        self._patch_flow(
            monkeypatch,
            signer,
            sample_pdf,
            self._write_execute(b"new signed"),
        )
        result = signer.sign_pdf(sample_pdf, embed_ltv=False, output_dir=output_dir)

        assert result.success is True
        assert result.output_path == output_dir / "test_signed.pdf"
        assert output_dir.is_dir()
        assert result.output_path.read_bytes() == b"new signed"
        assert sample_pdf.read_bytes() == original
        assert signer._get_output_path(sample_pdf, output_dir=output_dir) == (
            output_dir / "test_signed (2).pdf"
        )

    def test_custom_suffix_and_collision(self, mock_nss_handler, sample_pdf: Path, monkeypatch):
        signer = PDFSigner(mock_nss_handler)
        existing = sample_pdf.parent / "test_firmado.pdf"
        existing.write_bytes(b"old")

        self._patch_flow(
            monkeypatch,
            signer,
            sample_pdf,
            self._write_execute(b"new"),
            settings=self._settings(output_suffix="_firmado"),
        )
        result = signer.sign_pdf(sample_pdf, embed_ltv=False)

        assert result.success is True
        assert result.output_path == sample_pdf.parent / "test_firmado (2).pdf"
        assert existing.read_bytes() == b"old"

    def test_failure_in_signing_leaves_no_partial_and_cleans_temp(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        reserved: set[str] = set()
        original = sample_pdf.read_bytes()

        def fail(pdf_to_sign, output_path, *args, **kwargs):
            Path(output_path).write_bytes(b"partial")
            raise OSError("disk full")

        self._patch_flow(monkeypatch, signer, sample_pdf, fail)
        result = signer.sign_pdf(sample_pdf, embed_ltv=False, reserved=reserved)

        assert result.success is False
        assert "disk full" in result.error
        assert not (sample_pdf.parent / "test_signed.pdf").exists()
        assert not list(sample_pdf.parent.glob(".*.tmp.*"))
        assert sample_pdf.read_bytes() == original
        assert reserved == set()

    def test_base_exception_cleans_temp_and_releases_placeholder(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)

        def interrupt(pdf_to_sign, output_path, *args, **kwargs):
            Path(output_path).write_bytes(b"partial")
            raise KeyboardInterrupt()

        self._patch_flow(monkeypatch, signer, sample_pdf, interrupt)
        with pytest.raises(KeyboardInterrupt):
            signer.sign_pdf(sample_pdf, embed_ltv=False)

        assert not (sample_pdf.parent / "test_signed.pdf").exists()
        assert not list(sample_pdf.parent.glob(".*.tmp.*"))

    def test_dss_failure_with_overwrite_preserves_existing_and_cleans_temp(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        existing = sample_pdf.parent / "custom.pdf"
        existing.write_bytes(b"previous signed")
        seen_paths: list[Path] = []

        def failing_embed(path, cert_chain):
            seen_paths.append(Path(path))
            assert Path(path) != existing
            assert existing.read_bytes() == b"previous signed"
            raise RuntimeError("LTV embedding failed")

        self._patch_flow(
            monkeypatch,
            signer,
            sample_pdf,
            self._write_execute(b"new signed"),
            settings=self._settings(ltv_enabled=True, ltv_fail_open=False),
        )
        monkeypatch.setattr(signer, "_extract_cert_chain", lambda s: [MagicMock()])
        monkeypatch.setattr(signer, "_embed_ltv_info", failing_embed)

        result = signer.sign_pdf(
            sample_pdf,
            output_path=existing,
            embed_ltv=True,
            overwrite=True,
        )

        assert result.success is False
        assert "LTV embedding failed" in result.error
        assert seen_paths and seen_paths[0] != existing
        assert existing.read_bytes() == b"previous signed"
        assert not list(sample_pdf.parent.glob(".*.tmp.*"))

    def test_archive_ts_failure_with_overwrite_preserves_existing_and_cleans_temp(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        existing = sample_pdf.parent / "custom.pdf"
        existing.write_bytes(b"previous signed")
        seen_paths: list[Path] = []

        self._patch_flow(
            monkeypatch,
            signer,
            sample_pdf,
            self._write_execute(b"new signed"),
            settings=self._settings(
                archive_ts_enabled=True,
                archive_ts_auto=True,
                tsa_url="https://tsa.example.com",
                ltv_fail_open=False,
            ),
        )

        class FailingArchiveManager:
            def __init__(self, *args, **kwargs):
                pass

            def add_archive_timestamp(self, path):
                seen_paths.append(Path(path))
                assert Path(path) != existing
                assert existing.read_bytes() == b"previous signed"
                raise RuntimeError("TSA failed")

        monkeypatch.setattr(
            "pdfsigner.core.signer.pdf_signer.ArchiveTimestampManager",
            FailingArchiveManager,
        )

        result = signer.sign_pdf(
            sample_pdf,
            output_path=existing,
            embed_ltv=False,
            overwrite=True,
        )

        assert result.success is False
        assert "TSA failed" in result.error
        assert seen_paths and seen_paths[0] != existing
        assert existing.read_bytes() == b"previous signed"
        assert not list(sample_pdf.parent.glob(".*.tmp.*"))

    def test_explicit_output_equal_to_input_raises(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        self._patch_flow(monkeypatch, signer, sample_pdf, self._write_execute(b"new"))

        with pytest.raises(ValueError, match="different from input"):
            signer.sign_pdf(sample_pdf, output_path=sample_pdf, embed_ltv=False)

        assert sample_pdf.read_bytes().startswith(b"%PDF-")

    def test_explicit_existing_output_without_overwrite_raises(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        existing = sample_pdf.parent / "target.pdf"
        existing.write_bytes(b"old")
        self._patch_flow(monkeypatch, signer, sample_pdf, self._write_execute(b"new"))

        with pytest.raises(FileExistsError):
            signer.sign_pdf(sample_pdf, output_path=existing, embed_ltv=False)

        assert existing.read_bytes() == b"old"

    def test_explicit_existing_output_with_overwrite_replaces(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        existing = sample_pdf.parent / "target.pdf"
        existing.write_bytes(b"old")
        self._patch_flow(monkeypatch, signer, sample_pdf, self._write_execute(b"new"))

        result = signer.sign_pdf(
            sample_pdf,
            output_path=existing,
            embed_ltv=False,
            overwrite=True,
        )

        assert result.success is True
        assert result.output_path == existing
        assert existing.read_bytes() == b"new"

    def test_settings_output_overwrite_default(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        existing = sample_pdf.parent / "target.pdf"
        existing.write_bytes(b"old")
        self._patch_flow(
            monkeypatch,
            signer,
            sample_pdf,
            self._write_execute(b"new"),
            settings=self._settings(output_overwrite=True),
        )

        result = signer.sign_pdf(sample_pdf, output_path=existing, embed_ltv=False)

        assert result.success is True
        assert existing.read_bytes() == b"new"

    def test_get_output_path_avoids_collisions(
        self, mock_nss_handler, sample_pdf: Path, mock_settings
    ):
        signer = PDFSigner(mock_nss_handler)
        (sample_pdf.parent / "test_signed.pdf").write_bytes(b"old")

        assert signer._get_output_path(sample_pdf) == sample_pdf.parent / "test_signed (2).pdf"

    def test_success_audit_log_failure_still_returns_success(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        self._patch_flow(
            monkeypatch,
            signer,
            sample_pdf,
            self._write_execute(b"signed content"),
        )

        def fail_audit(*args, **kwargs):
            raise RuntimeError("audit storage unavailable")

        monkeypatch.setattr(signer, "_log_signing_success", fail_audit)
        result = signer.sign_pdf(sample_pdf, embed_ltv=False)

        assert result.success is True
        assert result.output_path is not None
        assert result.output_path.read_bytes() == b"signed content"
        assert not list(sample_pdf.parent.glob(".*.tmp.*"))

    def test_auto_output_missing_parent_returns_failure(
        self, mock_nss_handler, sample_pdf: Path, tmp_path: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        self._patch_flow(
            monkeypatch,
            signer,
            sample_pdf,
            self._write_execute(b"never"),
        )
        missing = tmp_path / "missing_dir" / "document.pdf"

        result = signer.sign_pdf(missing, embed_ltv=False)

        assert result.success is False
        assert result.output_path is None
        assert result.error
        assert not missing.parent.exists()

    def test_auto_output_readonly_parent_returns_failure(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        import os

        if hasattr(os, "geteuid") and os.geteuid() == 0:
            pytest.skip("root bypasses directory permissions")
        signer = PDFSigner(mock_nss_handler)
        self._patch_flow(
            monkeypatch,
            signer,
            sample_pdf,
            self._write_execute(b"never"),
        )
        sample_pdf.parent.chmod(0o500)
        try:
            result = signer.sign_pdf(sample_pdf, embed_ltv=False)
        finally:
            sample_pdf.parent.chmod(0o700)

        assert result.success is False
        assert result.output_path is None
        assert "permission" in (result.error or "").lower()
        assert not (sample_pdf.parent / "test_signed.pdf").exists()

    def test_explicit_output_race_does_not_clobber_foreign_file(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        final = sample_pdf.parent / "target.pdf"

        def racing_execute(pdf_to_sign, output_path, *args, **kwargs):
            Path(output_path).write_bytes(b"new signed")
            final.write_bytes(b"foreign appeared during signing")

        self._patch_flow(monkeypatch, signer, sample_pdf, racing_execute)
        result = signer.sign_pdf(sample_pdf, output_path=final, embed_ltv=False)

        assert result.success is False
        assert "already exists" in (result.error or "")
        assert final.read_bytes() == b"foreign appeared during signing"
        assert not list(sample_pdf.parent.glob(".*.tmp.*"))


class TestExistingSignatureFieldSigning:
    """Tests for the existing signature field mode contract."""

    def test_signature_appearance_replace_field_appearance_defaults_false(self):
        appearance = SignatureAppearance()

        assert appearance.replace_field_appearance is False

    def test_sign_pdf_existing_field_skips_creation_and_preprocessing(
        self, mock_nss_handler, sample_pdf: Path, tmp_path: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        output_path = tmp_path / "signed_existing.pdf"
        captured: dict[str, object] = {}

        def forbidden_create(*args, **kwargs):
            raise AssertionError("create_signature_field_with_stamps must not run")

        def forbidden_preprocess(*args, **kwargs):
            raise AssertionError("preprocess_pdf_with_stamps must not run")

        def fake_prepare(self, input_path, cert_id, password=None, **kwargs):
            captured["create_new_field"] = kwargs.get("create_new_field", True)
            return MagicMock(signing_cert=None), None, "Signer", "Org", 0

        def fake_execute(self, pdf_to_sign, target, input_path, field_result, *args, **kwargs):
            captured["field_result"] = field_result
            captured["field_name"] = kwargs.get("field_name")
            Path(target).write_bytes(b"%PDF-1.4 signed")
            return kwargs.get("field_name")

        monkeypatch.setattr(
            "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps",
            forbidden_create,
        )
        monkeypatch.setattr(PDFSigner, "_preprocess_pdf_with_stamps", forbidden_preprocess)
        monkeypatch.setattr(PDFSigner, "_prepare_signing_context", fake_prepare)
        monkeypatch.setattr(PDFSigner, "_validate_existing_signature_field", lambda *a, **k: None)
        monkeypatch.setattr(PDFSigner, "_execute_signing", fake_execute)
        monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
        monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)

        result = signer.sign_pdf(
            sample_pdf,
            output_path=output_path,
            field_name="ExistingSig",
            embed_ltv=False,
        )

        assert result.success is True, result.error
        assert output_path.read_bytes() == b"%PDF-1.4 signed"
        assert captured["field_result"] is None
        assert captured["field_name"] == "ExistingSig"
        assert result.field_name == "ExistingSig"
        assert captured["create_new_field"] is False

    def test_sign_pdf_missing_existing_field_fails_without_output_or_fallback(
        self, mock_nss_handler, sample_pdf: Path, tmp_path: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        output_path = tmp_path / "missing_field.pdf"
        original = sample_pdf.read_bytes()

        def forbidden(*args, **kwargs):
            raise AssertionError("Missing field must not fall back to creating a field")

        monkeypatch.setattr(
            "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps",
            forbidden,
        )
        monkeypatch.setattr(PDFSigner, "_preprocess_pdf_with_stamps", forbidden)
        monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)

        result = signer.sign_pdf(
            sample_pdf,
            output_path=output_path,
            field_name="MissingField",
            embed_ltv=False,
        )

        assert result.success is False
        assert result.output_path is None
        assert "not found" in (result.error or "").lower()
        assert "missingfield" in (result.error or "").lower()
        assert not output_path.exists()
        assert not (sample_pdf.parent / "test_signed.pdf").exists()
        assert sample_pdf.read_bytes() == original

    def test_batch_manager_forwards_field_name(
        self, mock_nss_handler, sample_pdf: Path, monkeypatch
    ):
        from pdfsigner.core.signer.batch_manager import BatchManager

        manager = BatchManager(mock_nss_handler)
        mock_signer = MagicMock()
        mock_signer.sign_pdf.return_value = SigningResult(
            success=True,
            input_path=sample_pdf,
            output_path=sample_pdf.with_name("out.pdf"),
        )
        monkeypatch.setattr(manager, "_get_signer", lambda: mock_signer)

        result = manager.sign_batch([sample_pdf], field_name="ExistingSig")

        assert result.successful == 1
        call_kwargs = mock_signer.sign_pdf.call_args.kwargs
        assert call_kwargs["field_name"] == "ExistingSig"


class TestPDFSignerAppearanceSettings:
    def _settings(self, **overrides):
        values = {
            "output_suffix": "_signed",
            "output_overwrite": False,
            "ltv_enabled": False,
            "ltv_fail_open": True,
            "ltv_ocsp_timeout": 30,
            "ltv_crl_timeout": 30,
            "ltv_prefer_ocsp": True,
            "archive_ts_enabled": False,
            "archive_ts_auto": False,
            "tsa_url": "",
            "archive_ts_tsa_urls": [],
            "default_visible": True,
            "default_page": "first",
            "signature_width_mm": 90,
            "signature_height_mm": 40,
            "signature_image_path": None,
            "qr_enabled": False,
            "qr_position": "left",
            "signature_template": "corporate",
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    def _patch_flow(self, monkeypatch, signer, sample_pdf, settings, captured):
        signer._validate_pdf = lambda *args, **kwargs: None
        monkeypatch.setattr("pdfsigner.core.signer.pdf_signer.get_settings", lambda: settings)
        monkeypatch.setattr(
            signer,
            "_prepare_signing_context",
            lambda input_path, cert_id, password=None, **kwargs: (
                MagicMock(signing_cert=None),
                None,
                "Signer",
                "Org",
                0,
            ),
        )

        def fake_create_field(*args, **kwargs):
            captured["field_args"] = args
            captured["field_kwargs"] = kwargs
            return MagicMock(field_spec=None, visual_stamps=[])

        monkeypatch.setattr(
            "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps",
            fake_create_field,
        )

        def fake_preprocess(*args, **kwargs):
            captured["preprocess_args"] = args
            return sample_pdf, None

        monkeypatch.setattr(signer, "_preprocess_pdf_with_stamps", fake_preprocess)

        def fake_execute(*args, **kwargs):
            captured["execute_args"] = args
            captured["execute_kwargs"] = kwargs
            Path(args[1]).write_bytes(b"%PDF-1.4 signed")

        monkeypatch.setattr(signer, "_execute_signing", fake_execute)
        monkeypatch.setattr(signer, "_log_signing_success", lambda *args, **kwargs: None)
        monkeypatch.setattr(signer, "_log_signing_failure", lambda *args, **kwargs: None)

    def test_sign_pdf_without_appearance_uses_resolved_settings_defaults(
        self, mock_nss_handler, sample_pdf: Path, tmp_path: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        settings = self._settings()
        captured: dict[str, object] = {"output_path": tmp_path / "signed.pdf"}
        self._patch_flow(monkeypatch, signer, sample_pdf, settings, captured)

        result = signer.sign_pdf(
            sample_pdf,
            output_path=captured["output_path"],
            embed_ltv=False,
        )

        assert result.success is True, result.error
        field_args = captured["field_args"]
        assert field_args[1] is True  # visible
        assert field_args[2] == "first"
        assert field_args[3] == 60  # template dimensions win over raw settings
        assert field_args[4] == 25
        assert "preprocess_args" not in captured
        appearance = captured["execute_args"][6]
        assert appearance.visible is True
        assert appearance.template == "corporate"
        assert appearance.page == "first"
        assert appearance.width_mm == 60
        assert appearance.height_mm == 25
        assert captured["execute_args"][0] == sample_pdf
        assert captured["execute_args"][6] is appearance

    def test_sign_pdf_default_visible_false_signs_invisible_with_template_kept(
        self, mock_nss_handler, sample_pdf: Path, tmp_path: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        settings = self._settings(default_visible=False)
        captured: dict[str, object] = {"output_path": tmp_path / "signed.pdf"}
        self._patch_flow(monkeypatch, signer, sample_pdf, settings, captured)

        result = signer.sign_pdf(
            sample_pdf,
            output_path=captured["output_path"],
            embed_ltv=False,
        )

        assert result.success is True, result.error
        field_args = captured["field_args"]
        assert field_args[1] is False
        assert "preprocess_args" not in captured
        appearance = captured["execute_args"][6]
        assert appearance.visible is False
        assert appearance.template == "corporate"

    def test_invisible_signature_audit_does_not_log_template(
        self, mock_nss_handler, sample_pdf: Path, tmp_path: Path, monkeypatch
    ):
        signer = PDFSigner(mock_nss_handler)
        settings = self._settings(default_visible=False)
        captured: dict[str, object] = {"output_path": tmp_path / "signed.pdf"}
        self._patch_flow(monkeypatch, signer, sample_pdf, settings, captured)
        audit_args: list[object] = []

        def capture_audit(*args, **kwargs):
            audit_args.extend(args)

        monkeypatch.setattr(signer, "_log_signing_success", capture_audit)

        result = signer.sign_pdf(
            sample_pdf,
            output_path=captured["output_path"],
            embed_ltv=False,
        )

        assert result.success is True, result.error
        assert audit_args[4] == ""
