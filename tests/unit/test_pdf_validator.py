"""
test_pdf_validator.py - Tests for PDFValidator

Author: Homero Thompson del Lago del Terror
"""

from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

from pdfsigner.core.validator.pdf_validator import (
    LTVInfo,
    PAdESLevel,
    PDFValidator,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)


class TestSignatureStatus:
    """Tests for SignatureStatus enum."""

    def test_valid_status(self):
        """Test VALID status value."""
        assert SignatureStatus.VALID.value == "valid"

    def test_invalid_status(self):
        """Test INVALID status value."""
        assert SignatureStatus.INVALID.value == "invalid"

    def test_unknown_status(self):
        """Test UNKNOWN status value."""
        assert SignatureStatus.UNKNOWN.value == "unknown"

    def test_indeterminate_status(self):
        """Test INDETERMINATE status value."""
        assert SignatureStatus.INDETERMINATE.value == "indeterminate"

    def test_new_trust_statuses(self):
        """Test new trust-related status values."""
        assert SignatureStatus.INTACT_UNTRUSTED.value == "intact_untrusted"
        assert SignatureStatus.REVOKED.value == "revoked"
        assert SignatureStatus.EXPIRED.value == "expired"


class TestSignatureInfo:
    """Tests for SignatureInfo dataclass."""

    def test_creation(self):
        """Test creating SignatureInfo."""
        info = SignatureInfo(
            signer_name="Test User",
            signer_email="test@example.com",
            signing_time=datetime.now(),
            is_timestamp_valid=True,
            certificate_issuer="Test CA",
            certificate_serial="abc123",
            certificate_valid_from=datetime(2024, 1, 1),
            certificate_valid_to=datetime(2025, 1, 1),
            status=SignatureStatus.VALID,
            status_message="Valid signature",
            field_name="Signature1",
            covers_whole_document=True,
            is_modification_allowed=False,
            page_number=1,
        )

        assert info.signer_name == "Test User"
        assert info.status == SignatureStatus.VALID
        assert info.covers_whole_document is True

    def test_optional_fields(self):
        """Test SignatureInfo with optional fields as None."""
        info = SignatureInfo(
            signer_name="Test",
            signer_email=None,
            signing_time=None,
            is_timestamp_valid=False,
            certificate_issuer="CA",
            certificate_serial="123",
            certificate_valid_from=None,
            certificate_valid_to=None,
            status=SignatureStatus.UNKNOWN,
            status_message="Unknown",
            field_name="Sig1",
            covers_whole_document=False,
            is_modification_allowed=False,
            page_number=None,
        )

        assert info.signer_email is None
        assert info.signing_time is None
        assert info.page_number is None


class TestValidationResult:
    """Tests for ValidationResult dataclass."""

    def test_unsigned_document(self, temp_dir: Path):
        """Test result for unsigned document."""
        result = ValidationResult(
            file_path=temp_dir / "unsigned.pdf",
            is_signed=False,
            signature_count=0,
            all_valid=True,
            signatures=[],
        )

        assert result.is_signed is False
        assert result.signature_count == 0
        assert result.all_valid is True

    def test_signed_document_all_valid(self, temp_dir: Path):
        """Test result for document with all valid signatures."""
        signatures = [
            SignatureInfo(
                signer_name="User1",
                signer_email=None,
                signing_time=None,
                is_timestamp_valid=True,
                certificate_issuer="CA",
                certificate_serial="1",
                certificate_valid_from=None,
                certificate_valid_to=None,
                status=SignatureStatus.VALID,
                status_message="Valid",
                field_name="Sig1",
                covers_whole_document=True,
                is_modification_allowed=False,
                page_number=None,
            ),
        ]

        result = ValidationResult(
            file_path=temp_dir / "signed.pdf",
            is_signed=True,
            signature_count=1,
            all_valid=True,
            signatures=signatures,
        )

        assert result.is_signed is True
        assert result.all_valid is True

    def test_result_with_error(self, temp_dir: Path):
        """Test result with error."""
        result = ValidationResult(
            file_path=temp_dir / "error.pdf",
            is_signed=False,
            signature_count=0,
            all_valid=False,
            signatures=[],
            error="Could not read PDF",
        )

        assert result.error == "Could not read PDF"


class TestPDFValidator:
    """Tests for PDFValidator class."""

    def test_initialization(self):
        """Test validator initialization."""
        validator = PDFValidator()

        assert validator is not None

    def test_validate_missing_file(self, temp_dir: Path):
        """Test validating non-existent file."""
        validator = PDFValidator()
        pdf_path = temp_dir / "nonexistent.pdf"

        result = validator.validate(pdf_path)

        assert result.is_signed is False
        assert result.error is not None

    def test_validate_unsigned_pdf(self, sample_pdf: Path):
        """Test validating unsigned PDF."""
        validator = PDFValidator()

        result = validator.validate(sample_pdf)

        assert result.is_signed is False
        assert result.signature_count == 0
        assert result.all_valid is True
        assert len(result.signatures) == 0

    def test_validate_corrupted_file(self, temp_dir: Path):
        """Test validating corrupted file."""
        validator = PDFValidator()
        corrupted = temp_dir / "corrupted.pdf"
        corrupted.write_bytes(b"not a pdf")

        result = validator.validate(corrupted)

        assert result.is_signed is False
        assert result.error is not None

    def test_validate_encrypted_pdf_reports_error_not_unsigned_success(self, temp_dir: Path):
        """Encrypted PDFs must fail clearly instead of reporting valid/unsigned."""
        import fitz

        validator = PDFValidator()
        encrypted = temp_dir / "encrypted.pdf"
        doc = fitz.open()
        try:
            page = doc.new_page(width=300, height=400)
            page.insert_text((72, 72), "Encrypted content")
            doc.save(
                str(encrypted),
                encryption=fitz.PDF_ENCRYPT_AES_256,
                owner_pw="owner-secret",
                user_pw="pdf-secret",
            )
        finally:
            doc.close()

        result = validator.validate(encrypted)

        assert result.is_signed is False
        assert result.signature_count == 0
        assert result.all_valid is False
        assert result.all_trusted is False
        assert result.error is not None
        assert "encrypted" in result.error.lower()
        assert "password" in result.error.lower()

    def test_get_signature_count_unsigned(self, sample_pdf: Path):
        """Test signature count for unsigned PDF."""
        validator = PDFValidator()

        count = validator.get_signature_count(sample_pdf)

        assert count == 0

    def test_get_signature_count_missing_file(self, temp_dir: Path):
        """Test signature count for missing file."""
        validator = PDFValidator()

        count = validator.get_signature_count(temp_dir / "missing.pdf")

        assert count == 0

    def test_is_signed_unsigned(self, sample_pdf: Path):
        """Test is_signed for unsigned PDF."""
        validator = PDFValidator()

        result = validator.is_signed(sample_pdf)

        assert result is False

    def test_is_signed_missing_file(self, temp_dir: Path):
        """Test is_signed for missing file."""
        validator = PDFValidator()

        result = validator.is_signed(temp_dir / "missing.pdf")

        assert result is False

    def test_extract_cn_with_cn(self):
        """Test CN extraction from subject."""
        validator = PDFValidator()

        cn = validator._extract_cn("CN=John Doe,O=Test Org,C=US")

        assert cn == "John Doe"

    def test_extract_cn_without_cn(self):
        """Test CN extraction when no CN present."""
        validator = PDFValidator()

        cn = validator._extract_cn("O=Test Org,C=US")

        assert cn == "O=Test Org,C=US"

    def test_extract_cn_multiple_parts(self):
        """Test CN extraction with multiple CN parts."""
        validator = PDFValidator()

        cn = validator._extract_cn("CN=Test,OU=Unit,O=Org")

        assert cn == "Test"

    def test_extract_email_none(self):
        """Test email extraction when no email in cert."""
        validator = PDFValidator()
        mock_cert = MagicMock()
        mock_cert.extensions = []

        email = validator._extract_email(mock_cert)

        assert email is None

    def test_create_error_info(self):
        """Test creating error SignatureInfo."""
        validator = PDFValidator()

        info = validator._create_error_info("Signature1", "Test error")

        assert info.signer_name == "Unknown"
        assert info.status == SignatureStatus.UNKNOWN
        assert "Test error" in info.status_message
        assert info.field_name == "Signature1"

    def test_get_signature_fields_empty(self):
        """Test getting signature fields from PDF without signatures."""
        validator = PDFValidator()
        mock_reader = MagicMock()
        mock_reader.embedded_regular_signatures = []

        fields = validator._get_signature_fields(mock_reader)

        assert fields == []

    def test_get_signature_fields_with_signatures(self):
        """Test getting signature fields from signed PDF."""
        validator = PDFValidator()
        mock_reader = MagicMock()

        mock_sig1 = MagicMock()
        mock_sig1.field_name = "Signature1"
        mock_sig2 = MagicMock()
        mock_sig2.field_name = "Signature2"

        mock_reader.embedded_regular_signatures = [mock_sig1, mock_sig2]

        fields = validator._get_signature_fields(mock_reader)

        assert len(fields) == 2
        assert "Signature1" in fields
        assert "Signature2" in fields


class TestPDFValidatorWithMockedSignatures:
    """Tests for PDFValidator with mocked signed PDFs."""

    @pytest.fixture
    def mock_signed_reader(self):
        """Create a mock reader with signatures."""
        reader = MagicMock()

        mock_sig = MagicMock()
        mock_sig.field_name = "Signature1"

        mock_cert = MagicMock()
        mock_cert.subject.human_friendly = "CN=Test User,O=Test Org"
        mock_cert.issuer.human_friendly = "CN=Test CA"
        mock_cert.serial_number = 12345
        mock_cert.not_valid_before = datetime(2024, 1, 1)
        mock_cert.not_valid_after = datetime(2025, 1, 1)
        mock_cert.extensions = []

        mock_sig.signer_cert = mock_cert

        reader.embedded_signatures = [mock_sig]

        return reader

    def test_validate_signature_field_not_found(self):
        """Test validation when signature field not in list."""
        validator = PDFValidator()
        mock_reader = MagicMock()
        mock_reader.embedded_regular_signatures = []

        info = validator._validate_signature(mock_reader, "NonExistent", Path("test.pdf"))

        assert info.status == SignatureStatus.UNKNOWN
        assert "not found" in info.status_message.lower()


class TestHybridPDFHandling:
    """Tests for hybrid-reference PDF handling."""

    def test_create_hybrid_pdf_info_with_cert(self):
        """Test creating hybrid PDF info when certificate is available."""
        validator = PDFValidator()

        mock_sig = MagicMock()
        mock_cert = MagicMock()
        mock_cert.subject.human_friendly = "CN=John Doe,O=Acme Corp"
        mock_cert.issuer.human_friendly = "CN=Acme CA"
        mock_cert.serial_number = 0x123ABC
        mock_cert.not_valid_before = datetime(2024, 1, 1)
        mock_cert.not_valid_after = datetime(2025, 12, 31)
        mock_cert.extensions = []
        mock_sig.signer_cert = mock_cert

        info = validator._create_hybrid_pdf_info("Signature1", mock_sig)

        assert info.signer_name == "John Doe"
        assert info.certificate_issuer == "Acme CA"
        assert info.certificate_serial == "123abc"
        assert info.status == SignatureStatus.INDETERMINATE
        assert "hybrid PDF format" in info.status_message
        assert info.field_name == "Signature1"

    def test_create_hybrid_pdf_info_without_cert(self):
        """Test creating hybrid PDF info when certificate is not available."""
        validator = PDFValidator()

        info = validator._create_hybrid_pdf_info("Signature1", None)

        assert info.signer_name == "Unknown"
        assert info.certificate_issuer == "Unknown"
        assert info.status == SignatureStatus.INDETERMINATE
        assert "hybrid PDF format" in info.status_message

    def test_create_hybrid_pdf_info_cert_extraction_fails(self):
        """Test creating hybrid PDF info when certificate extraction fails."""
        validator = PDFValidator()

        mock_sig = MagicMock()
        mock_sig.signer_cert = MagicMock()
        mock_sig.signer_cert.subject.human_friendly = None  # Will cause exception

        info = validator._create_hybrid_pdf_info("Signature1", mock_sig)

        # Should fall back to Unknown values
        assert info.signer_name == "Unknown"
        assert info.status == SignatureStatus.INDETERMINATE

    def test_hybrid_error_message_detection(self):
        """Test that hybrid-reference error messages are correctly detected."""
        # Typical pyHanko error message
        error_msg = "Settings do not permit validation of signatures in hybrid-reference files."
        assert "hybrid-reference" in error_msg.lower()

        # Variation of the message
        error_msg2 = "Cannot process HYBRID-REFERENCE PDF structure"
        assert "hybrid-reference" in error_msg2.lower()


class TestExtractCNEdgeCases:
    """Tests for _extract_cn edge cases."""

    def test_extract_cn_empty_string(self):
        """Test CN extraction from empty string."""
        validator = PDFValidator()

        cn = validator._extract_cn("")

        assert cn == ""

    def test_extract_cn_only_spaces(self):
        """Test CN extraction from string with only spaces."""
        validator = PDFValidator()

        cn = validator._extract_cn("   ")

        # Returns full string if no CN= found
        assert cn == "   "

    def test_extract_cn_with_special_characters(self):
        """Test CN extraction with special characters in name."""
        validator = PDFValidator()

        cn = validator._extract_cn("CN=James O'Brien-Smith,O=Test")

        assert cn == "James O'Brien-Smith"

    def test_extract_cn_with_comma_in_cn(self):
        """Test CN extraction when CN field itself is first part."""
        validator = PDFValidator()

        # CN is the first field even with comma
        cn = validator._extract_cn("CN=Doe, John,O=Corp")

        assert cn == "Doe"

    def test_extract_cn_lowercase_cn(self):
        """Test CN extraction when cn is lowercase."""
        validator = PDFValidator()

        # Should only match uppercase CN=
        cn = validator._extract_cn("cn=Test User,O=Org")

        assert cn == "cn=Test User,O=Org"  # Returns full string if no CN= found

    def test_extract_cn_cn_at_end(self):
        """Test CN extraction when CN is at the end."""
        validator = PDFValidator()

        cn = validator._extract_cn("O=Test Org,C=US,CN=Last Name")

        assert cn == "Last Name"


class TestExtractEmailWithMocks:
    """Tests for _extract_email with mocked certificates."""

    def test_extract_email_with_subject_alt_name(self):
        """Test email extraction from SubjectAltName extension."""
        validator = PDFValidator()

        mock_cert = MagicMock()
        mock_ext = MagicMock()
        mock_ext.oid.dotted_string = "2.5.29.17"  # SubjectAltName OID

        mock_name = MagicMock()
        mock_name.value = "user@example.com"
        mock_ext.value = [mock_name]

        mock_cert.extensions = [mock_ext]

        email = validator._extract_email(mock_cert)

        assert email == "user@example.com"

    def test_extract_email_with_multiple_alt_names(self):
        """Test email extraction when multiple alt names exist."""
        validator = PDFValidator()

        mock_cert = MagicMock()
        mock_ext = MagicMock()
        mock_ext.oid.dotted_string = "2.5.29.17"

        # First name without @, second with email
        mock_name1 = MagicMock()
        mock_name1.value = "example.com"
        mock_name2 = MagicMock()
        mock_name2.value = "test@example.com"
        mock_ext.value = [mock_name1, mock_name2]

        mock_cert.extensions = [mock_ext]

        email = validator._extract_email(mock_cert)

        assert email == "test@example.com"

    def test_extract_email_no_at_symbol(self):
        """Test email extraction when value has no @ symbol."""
        validator = PDFValidator()

        mock_cert = MagicMock()
        mock_ext = MagicMock()
        mock_ext.oid.dotted_string = "2.5.29.17"

        mock_name = MagicMock()
        mock_name.value = "notanemail"
        mock_ext.value = [mock_name]

        mock_cert.extensions = [mock_ext]

        email = validator._extract_email(mock_cert)

        assert email is None

    def test_extract_email_wrong_oid(self):
        """Test email extraction when extension has wrong OID."""
        validator = PDFValidator()

        mock_cert = MagicMock()
        mock_ext = MagicMock()
        mock_ext.oid.dotted_string = "2.5.29.99"  # Different OID

        mock_name = MagicMock()
        mock_name.value = "test@example.com"
        mock_ext.value = [mock_name]

        mock_cert.extensions = [mock_ext]

        email = validator._extract_email(mock_cert)

        assert email is None

    def test_extract_email_extension_raises_exception(self):
        """Test email extraction when extension access raises exception."""
        validator = PDFValidator()

        mock_cert = MagicMock()
        mock_cert.extensions = MagicMock()
        mock_cert.extensions.__iter__ = MagicMock(side_effect=Exception("Extension error"))

        email = validator._extract_email(mock_cert)

        assert email is None


class TestGetSignatureFieldsExceptions:
    """Tests for _get_signature_fields exception handling."""

    def test_get_signature_fields_raises_exception(self):
        """Test _get_signature_fields when embedded_regular_signatures raises."""
        validator = PDFValidator()

        mock_reader = MagicMock()
        type(mock_reader).embedded_regular_signatures = property(
            lambda self: (_ for _ in ()).throw(RuntimeError("Cannot access signatures"))
        )

        fields = validator._get_signature_fields(mock_reader)

        assert fields == []

    def test_get_signature_fields_iteration_fails(self):
        """Test _get_signature_fields when iteration fails."""
        validator = PDFValidator()

        mock_reader = MagicMock()
        mock_reader.embedded_regular_signatures = MagicMock()
        mock_reader.embedded_regular_signatures.__iter__ = MagicMock(
            side_effect=RuntimeError("Iteration failed")
        )

        fields = validator._get_signature_fields(mock_reader)

        assert fields == []


def _status(**overrides):
    """Build a status object with real PdfSignatureStatus semantics."""
    defaults = {
        "intact": True,
        "valid": True,
        "trusted": True,
        "trust_problem_indic": None,
        "revocation_details": None,
        "docmdp_ok": True,
        "seed_value_ok": True,
        "timestamp_validity": None,
        "content_timestamp_validity": None,
        "validation_time": datetime(2024, 1, 1, 12, 0, tzinfo=UTC),
        "signing_cert": MagicMock(),
        "error_time_horizon": None,
        "signer_reported_dt": datetime(2024, 1, 1, 11, 59, tzinfo=UTC),
        "coverage": SimpleNamespace(value=2),
        "modification_level": None,
    }
    defaults.update(overrides)
    return SimpleNamespace(**defaults)


def _mock_signature(
    field_name: str,
    cn: str = "Test User",
    issuer_cn: str = "Test CA",
    serial: int = 12345,
):
    mock_sig = MagicMock()
    mock_sig.field_name = field_name
    mock_cert = MagicMock()
    mock_cert.subject.human_friendly = f"CN={cn},O=Test Org"
    mock_cert.issuer.human_friendly = f"CN={issuer_cn}"
    mock_cert.serial_number = serial
    mock_cert.not_valid_before = datetime(2024, 1, 1)
    mock_cert.not_valid_after = datetime(2025, 1, 1)
    mock_cert.extensions = []
    mock_cert.dump.return_value = b"cert-bytes"
    mock_sig.signer_cert = mock_cert
    return mock_sig


class TestValidationLoopWithMocks:
    """Tests for validation loop with real status semantics."""

    def test_validate_multiple_signatures_all_valid(self, temp_dir: Path):
        """Test validation of PDF with multiple valid signatures."""
        from unittest.mock import mock_open, patch

        validator = PDFValidator()
        pdf_path = temp_dir / "multi_signed.pdf"
        mock_sig1 = _mock_signature("Signature1", "User One", "CA One", 1111)
        mock_sig2 = _mock_signature("Signature2", "User Two", "CA Two", 2222)

        with (
            patch("builtins.open", mock_open(read_data=b"%PDF-1.4")),
            patch("pdfsigner.core.validator.pdf_validator.PdfFileReader") as mock_reader_class,
            patch(
                "pdfsigner.core.validator.pdf_validator.build_validation_context",
                return_value=MagicMock(),
            ),
            patch("pdfsigner.core.validator.pdf_validator.validate_pdf_signature") as mock_validate,
        ):
            mock_reader = MagicMock()
            mock_reader.embedded_regular_signatures = [mock_sig1, mock_sig2]
            mock_reader.embedded_timestamp_signatures = []
            mock_reader_class.return_value = mock_reader
            mock_validate.side_effect = [_status(), _status()]

            result = validator.validate(pdf_path)

            assert result.is_signed is True
            assert result.signature_count == 2
            assert result.all_valid is True
            assert result.all_trusted is True
            assert len(result.signatures) == 2
            assert result.signatures[0].signer_name == "User One"
            assert result.signatures[1].signer_name == "User Two"

    def test_validate_multiple_signatures_one_invalid(self, temp_dir: Path):
        """Test validation when one signature is invalid."""
        from unittest.mock import mock_open, patch

        validator = PDFValidator()
        pdf_path = temp_dir / "mixed_signed.pdf"
        mock_sig1 = _mock_signature("Signature1", "Valid User", "CA", 1111)
        mock_sig2 = _mock_signature("Signature2", "Invalid User", "CA", 2222)

        with (
            patch("builtins.open", mock_open(read_data=b"%PDF-1.4")),
            patch("pdfsigner.core.validator.pdf_validator.PdfFileReader") as mock_reader_class,
            patch(
                "pdfsigner.core.validator.pdf_validator.build_validation_context",
                return_value=MagicMock(),
            ),
            patch("pdfsigner.core.validator.pdf_validator.validate_pdf_signature") as mock_validate,
        ):
            mock_reader = MagicMock()
            mock_reader.embedded_regular_signatures = [mock_sig1, mock_sig2]
            mock_reader.embedded_timestamp_signatures = []
            mock_reader_class.return_value = mock_reader
            mock_validate.side_effect = [
                _status(),
                _status(intact=False, valid=False, trusted=False),
            ]

            result = validator.validate(pdf_path)

            assert result.is_signed is True
            assert result.signature_count == 2
            assert result.all_valid is False
            assert result.all_trusted is False
            assert result.signatures[0].status == SignatureStatus.VALID
            assert result.signatures[1].status == SignatureStatus.INVALID


class TestValidateSignatureWithTimestamp:
    """Tests for _validate_signature with trust/timestamp information."""

    def _validate_with_status(self, status, field_name="Signature1"):
        from unittest.mock import patch

        validator = PDFValidator()
        mock_reader = MagicMock()
        mock_sig = _mock_signature(field_name)
        mock_reader.embedded_regular_signatures = [mock_sig]
        mock_reader.embedded_timestamp_signatures = []
        with (
            patch(
                "pdfsigner.core.validator.pdf_validator.build_validation_context",
                return_value=MagicMock(),
            ),
            patch(
                "pdfsigner.core.validator.pdf_validator.validate_pdf_signature",
                return_value=status,
            ),
        ):
            return validator._validate_signature(mock_reader, field_name, Path("test.pdf"))

    def test_validate_signature_with_valid_timestamp(self):
        timestamp = datetime(2024, 6, 15, 10, 30, tzinfo=UTC)
        status = _status(
            timestamp_validity=SimpleNamespace(
                valid=True,
                intact=True,
                trusted=True,
                timestamp=timestamp,
            )
        )
        info = self._validate_with_status(status)
        assert info.status == SignatureStatus.VALID
        assert info.trusted is True
        assert info.timestamp_trusted is True
        assert info.is_timestamp_valid is True
        assert info.signing_time == timestamp
        assert info.validation_time == timestamp

    def test_validate_signature_with_untrusted_timestamp(self):
        timestamp = datetime(2024, 6, 15, 10, 30, tzinfo=UTC)
        reported = datetime(2024, 6, 15, 10, 29, tzinfo=UTC)
        status = _status(
            signer_reported_dt=reported,
            timestamp_validity=SimpleNamespace(
                valid=True,
                intact=True,
                trusted=False,
                timestamp=timestamp,
            ),
        )
        info = self._validate_with_status(status)
        assert info.status == SignatureStatus.INDETERMINATE
        assert info.is_timestamp_valid is False
        assert info.timestamp_trusted is False
        assert info.signing_time == reported
        assert "timestamp" in info.status_message.lower()

    def test_validate_signature_untrusted_signer_is_intact_untrusted(self):
        from pyhanko.sign.ades.report import AdESIndeterminate

        status = _status(
            trusted=False,
            trust_problem_indic=AdESIndeterminate.NO_CERTIFICATE_CHAIN_FOUND,
        )
        info = self._validate_with_status(status)
        assert info.status == SignatureStatus.INTACT_UNTRUSTED
        assert info.trusted is False
        assert info.integrity_ok is True
        assert "not trusted" in info.status_message.lower()
        assert info.trust_problem == "NO_CERTIFICATE_CHAIN_FOUND"

    def test_validate_signature_revoked_certificate(self):
        reversal = SimpleNamespace(
            revocation_date=datetime(2024, 3, 1, tzinfo=UTC),
            revocation_reason=SimpleNamespace(name="key_compromise", native="key_compromise"),
            ca_revoked=False,
        )
        status = _status(
            trusted=False,
            revocation_details=reversal,
            trust_problem_indic=None,
        )
        info = self._validate_with_status(status)
        assert info.status == SignatureStatus.REVOKED
        assert info.trusted is False
        assert info.integrity_ok is True
        assert info.revocation_status == "revoked"
        assert "revoked" in info.status_message.lower()


class TestPAdESAssessmentFields:
    """Tests for the per-signature PAdES assessment fields on LTVInfo."""

    def test_ltv_info_exposes_assessment_fields_with_safe_defaults(self):
        info = LTVInfo()
        assert info.reasons == []
        assert info.has_vri_for_signature is False
        assert info.has_complete_revinfo is False
        assert info.archive_timestamp_valid is False
        assert info.archive_timestamp_covers_dss is False
        assert info.pades_level == PAdESLevel.UNKNOWN

    def test_create_error_info_reports_unknown_pades_reason(self):
        validator = PDFValidator()
        info = validator._create_error_info("Signature1", "broken signature")
        assert info.ltv_info is not None
        assert info.ltv_info.pades_level == PAdESLevel.UNKNOWN
        assert any("broken signature" in reason for reason in info.ltv_info.reasons)

    def test_assess_pades_level_tampered_status_is_unknown(self):
        from pdfsigner.core.validator.pades_assessment import assess_pades_level

        status = SimpleNamespace(intact=False, valid=False, timestamp_validity=None)
        info = assess_pades_level(
            Path("tampered.pdf"),
            MagicMock(),
            MagicMock(),
            status=status,
            doc_timestamps=[],
        )
        assert info.pades_level == PAdESLevel.UNKNOWN
        assert info.has_vri_for_signature is False
        assert info.has_complete_revinfo is False
        assert info.reasons
        assert "unknown" in info.reasons[0].lower()

    def test_detect_pades_level_legacy_uses_assessment_without_dss(self):
        from pdfsigner.core.validator.signature_validation import detect_pades_level

        reader = MagicMock()
        sig = MagicMock()
        sig.pkcs7_content = b"signature-contents"
        reader.embedded_regular_signatures = [sig]
        reader.root = {}
        reader.embedded_timestamp_signatures = []
        info = detect_pades_level(Path("legacy.pdf"), reader, False)
        assert info.pades_level == PAdESLevel.B_B
        assert info.has_vri_for_signature is False
