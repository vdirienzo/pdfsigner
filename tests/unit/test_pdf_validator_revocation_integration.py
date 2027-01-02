"""
test_pdf_validator_revocation_integration.py - RevocationChecker integration tests

Author: Homero Thompson del Lago del Terror

Tests for the integration between PDFValidator and RevocationChecker,
focusing on the _check_revocation_status method and its integration
with validate_signatures.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, Mock, patch

import pytest
from cryptography import x509
from cryptography.x509.oid import NameOID

from pdfsigner.core.certificate.revocation_checker import (
    RevocationResult,
    RevocationStatus,
)
from pdfsigner.core.validator.pdf_validator import (
    PDFValidator,
    SignatureStatus,
)


class TestCheckRevocationStatus:
    """Tests for _check_revocation_status method."""

    @pytest.fixture
    def validator(self):
        """Create PDFValidator instance."""
        return PDFValidator()

    @pytest.fixture
    def mock_cert(self):
        """Create a mock certificate."""
        cert = Mock(spec=x509.Certificate)
        cert.serial_number = 123456789
        cert.subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test User")])
        return cert

    @pytest.fixture
    def mock_issuer_cert(self):
        """Create a mock issuer certificate."""
        issuer = Mock(spec=x509.Certificate)
        issuer.subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test CA")])
        return issuer

    def test_check_revocation_status_disabled(self, validator, mock_cert, mock_issuer_cert):
        """Test _check_revocation_status returns None when disabled in settings."""
        with patch("pdfsigner.core.validator.pdf_validator.get_settings") as mock_settings:
            mock_settings.return_value.revocation_check_enabled = False

            status, message = validator._check_revocation_status(mock_cert, mock_issuer_cert)

            assert status is None
            assert message is None

    def test_check_revocation_status_with_valid_certificate(
        self, validator, mock_cert, mock_issuer_cert
    ):
        """Test _check_revocation_status with valid (GOOD) certificate."""
        with (
            patch("pdfsigner.core.validator.pdf_validator.get_settings") as mock_settings,
            patch("pdfsigner.core.validator.pdf_validator.RevocationChecker") as mock_checker_class,
        ):
            # Enable revocation check
            mock_settings.return_value.revocation_check_enabled = True
            mock_settings.return_value.revocation_prefer_ocsp = True
            mock_settings.return_value.revocation_check_timeout = 10
            mock_settings.return_value.revocation_cache_ttl = 300

            # Mock RevocationChecker to return GOOD status
            mock_checker = Mock()
            mock_result = RevocationResult(
                status=RevocationStatus.GOOD,
                method="OCSP",
                responder_url="http://ocsp.example.com",
            )
            mock_checker.check_revocation.return_value = mock_result
            mock_checker_class.return_value = mock_checker

            status, message = validator._check_revocation_status(mock_cert, mock_issuer_cert)

            assert status == "valid"
            assert message == "Valid (OCSP)"
            mock_checker.check_revocation.assert_called_once_with(mock_cert, mock_issuer_cert)

    def test_check_revocation_status_with_revoked_certificate(
        self, validator, mock_cert, mock_issuer_cert
    ):
        """Test _check_revocation_status with revoked certificate."""
        with (
            patch("pdfsigner.core.validator.pdf_validator.get_settings") as mock_settings,
            patch("pdfsigner.core.validator.pdf_validator.RevocationChecker") as mock_checker_class,
        ):
            # Enable revocation check
            mock_settings.return_value.revocation_check_enabled = True
            mock_settings.return_value.revocation_prefer_ocsp = True
            mock_settings.return_value.revocation_check_timeout = 10
            mock_settings.return_value.revocation_cache_ttl = 300

            # Mock RevocationChecker to return REVOKED status
            revocation_time = datetime.now(UTC) - timedelta(days=5)
            mock_checker = Mock()
            mock_result = RevocationResult(
                status=RevocationStatus.REVOKED,
                method="OCSP",
                responder_url="http://ocsp.example.com",
                revocation_time=revocation_time,
                revocation_reason="keyCompromise",
            )
            mock_checker.check_revocation.return_value = mock_result
            mock_checker_class.return_value = mock_checker

            status, message = validator._check_revocation_status(mock_cert, mock_issuer_cert)

            assert status == "revoked"
            assert "REVOKED on" in message
            assert "keyCompromise" in message

    def test_check_revocation_status_with_revoked_no_reason(
        self, validator, mock_cert, mock_issuer_cert
    ):
        """Test _check_revocation_status with revoked certificate without reason."""
        with (
            patch("pdfsigner.core.validator.pdf_validator.get_settings") as mock_settings,
            patch("pdfsigner.core.validator.pdf_validator.RevocationChecker") as mock_checker_class,
        ):
            # Enable revocation check
            mock_settings.return_value.revocation_check_enabled = True
            mock_settings.return_value.revocation_prefer_ocsp = True
            mock_settings.return_value.revocation_check_timeout = 10
            mock_settings.return_value.revocation_cache_ttl = 300

            # Mock RevocationChecker to return REVOKED status without reason
            revocation_time = datetime.now(UTC) - timedelta(days=3)
            mock_checker = Mock()
            mock_result = RevocationResult(
                status=RevocationStatus.REVOKED,
                method="CRL",
                responder_url="http://crl.example.com/test.crl",
                revocation_time=revocation_time,
                revocation_reason=None,
            )
            mock_checker.check_revocation.return_value = mock_result
            mock_checker_class.return_value = mock_checker

            status, message = validator._check_revocation_status(mock_cert, mock_issuer_cert)

            assert status == "revoked"
            assert "REVOKED on" in message
            # Should not include reason in parentheses
            assert "(" not in message or message.endswith(")")

    def test_check_revocation_status_with_unknown_status(
        self, validator, mock_cert, mock_issuer_cert
    ):
        """Test _check_revocation_status with unknown status (no OCSP/CRL endpoints)."""
        with (
            patch("pdfsigner.core.validator.pdf_validator.get_settings") as mock_settings,
            patch("pdfsigner.core.validator.pdf_validator.RevocationChecker") as mock_checker_class,
        ):
            # Enable revocation check
            mock_settings.return_value.revocation_check_enabled = True
            mock_settings.return_value.revocation_prefer_ocsp = True
            mock_settings.return_value.revocation_check_timeout = 10
            mock_settings.return_value.revocation_cache_ttl = 300

            # Mock RevocationChecker to return UNKNOWN status
            mock_checker = Mock()
            mock_result = RevocationResult(
                status=RevocationStatus.UNKNOWN,
                method="",
                error_message="No OCSP or CRL endpoints found",
            )
            mock_checker.check_revocation.return_value = mock_result
            mock_checker_class.return_value = mock_checker

            status, message = validator._check_revocation_status(mock_cert, mock_issuer_cert)

            assert status == "unknown"
            assert message == "No OCSP/CRL endpoints"

    def test_check_revocation_status_timeout_handling(self, validator, mock_cert, mock_issuer_cert):
        """Test _check_revocation_status handles timeout errors correctly."""
        with (
            patch("pdfsigner.core.validator.pdf_validator.get_settings") as mock_settings,
            patch("pdfsigner.core.validator.pdf_validator.RevocationChecker") as mock_checker_class,
        ):
            # Enable revocation check
            mock_settings.return_value.revocation_check_enabled = True
            mock_settings.return_value.revocation_prefer_ocsp = True
            mock_settings.return_value.revocation_check_timeout = 5
            mock_settings.return_value.revocation_cache_ttl = 300

            # Mock RevocationChecker to return ERROR status (timeout)
            mock_checker = Mock()
            mock_result = RevocationResult(
                status=RevocationStatus.ERROR,
                method="OCSP",
                error_message="Connection timeout after 5 seconds",
            )
            mock_checker.check_revocation.return_value = mock_result
            mock_checker_class.return_value = mock_checker

            status, message = validator._check_revocation_status(mock_cert, mock_issuer_cert)

            assert status == "error"
            assert "timeout" in message.lower()

    def test_check_revocation_status_network_error(self, validator, mock_cert, mock_issuer_cert):
        """Test _check_revocation_status handles network errors."""
        with (
            patch("pdfsigner.core.validator.pdf_validator.get_settings") as mock_settings,
            patch("pdfsigner.core.validator.pdf_validator.RevocationChecker") as mock_checker_class,
        ):
            # Enable revocation check
            mock_settings.return_value.revocation_check_enabled = True
            mock_settings.return_value.revocation_prefer_ocsp = True
            mock_settings.return_value.revocation_check_timeout = 10
            mock_settings.return_value.revocation_cache_ttl = 300

            # Mock RevocationChecker to return ERROR status
            mock_checker = Mock()
            mock_result = RevocationResult(
                status=RevocationStatus.ERROR,
                method="OCSP",
                error_message="Network unreachable",
            )
            mock_checker.check_revocation.return_value = mock_result
            mock_checker_class.return_value = mock_checker

            status, message = validator._check_revocation_status(mock_cert, mock_issuer_cert)

            assert status == "error"
            assert message == "Network unreachable"

    def test_check_revocation_status_exception_handling(
        self, validator, mock_cert, mock_issuer_cert
    ):
        """Test _check_revocation_status handles exceptions gracefully."""
        with (
            patch("pdfsigner.core.validator.pdf_validator.get_settings") as mock_settings,
            patch("pdfsigner.core.validator.pdf_validator.RevocationChecker") as mock_checker_class,
        ):
            # Enable revocation check
            mock_settings.return_value.revocation_check_enabled = True
            mock_settings.return_value.revocation_prefer_ocsp = True
            mock_settings.return_value.revocation_check_timeout = 10
            mock_settings.return_value.revocation_cache_ttl = 300

            # Mock RevocationChecker to raise exception
            mock_checker = Mock()
            mock_checker.check_revocation.side_effect = RuntimeError("Unexpected error")
            mock_checker_class.return_value = mock_checker

            status, message = validator._check_revocation_status(mock_cert, mock_issuer_cert)

            assert status == "error"
            assert message == "Unexpected error"

    def test_check_revocation_status_no_issuer_cert(self, validator, mock_cert):
        """Test _check_revocation_status when issuer cert is None."""
        with (
            patch("pdfsigner.core.validator.pdf_validator.get_settings") as mock_settings,
            patch("pdfsigner.core.validator.pdf_validator.RevocationChecker") as mock_checker_class,
        ):
            # Enable revocation check
            mock_settings.return_value.revocation_check_enabled = True
            mock_settings.return_value.revocation_prefer_ocsp = True
            mock_settings.return_value.revocation_check_timeout = 10
            mock_settings.return_value.revocation_cache_ttl = 300

            # Mock RevocationChecker - should be called with None issuer
            mock_checker = Mock()
            mock_result = RevocationResult(
                status=RevocationStatus.GOOD,
                method="CRL",
                responder_url="http://crl.example.com",
            )
            mock_checker.check_revocation.return_value = mock_result
            mock_checker_class.return_value = mock_checker

            status, message = validator._check_revocation_status(mock_cert, None)

            assert status == "valid"
            assert message == "Valid (CRL)"
            mock_checker.check_revocation.assert_called_once_with(mock_cert, None)

    def test_check_revocation_status_checker_initialization(
        self, validator, mock_cert, mock_issuer_cert
    ):
        """Test _check_revocation_status passes correct settings to RevocationChecker."""
        with (
            patch("pdfsigner.core.validator.pdf_validator.get_settings") as mock_settings,
            patch("pdfsigner.core.validator.pdf_validator.RevocationChecker") as mock_checker_class,
        ):
            # Configure specific settings
            mock_settings.return_value.revocation_check_enabled = True
            mock_settings.return_value.revocation_prefer_ocsp = False
            mock_settings.return_value.revocation_check_timeout = 25
            mock_settings.return_value.revocation_cache_ttl = 600

            # Mock RevocationChecker
            mock_checker = Mock()
            mock_result = RevocationResult(status=RevocationStatus.GOOD, method="CRL")
            mock_checker.check_revocation.return_value = mock_result
            mock_checker_class.return_value = mock_checker

            validator._check_revocation_status(mock_cert, mock_issuer_cert)

            # Verify RevocationChecker was initialized with correct parameters
            mock_checker_class.assert_called_once_with(
                prefer_ocsp=False,
                ocsp_timeout=25,
                crl_timeout=25,
                ocsp_cache_ttl=600,
            )


class TestValidateSignaturesWithNewTrustPath:
    """Integration tests for validate() using pyHanko status/DSS semantics."""

    @pytest.fixture
    def validator(self):
        return PDFValidator()

    @staticmethod
    def _reader_and_sig():
        from types import SimpleNamespace

        mock_sig = MagicMock()
        mock_sig.field_name = "Signature1"
        mock_cert = MagicMock()
        mock_cert.subject.human_friendly = "CN=Test User"
        mock_cert.issuer.human_friendly = "CN=Test CA"
        mock_cert.serial_number = 12345
        mock_cert.not_valid_before = datetime(2024, 1, 1)
        mock_cert.not_valid_after = datetime(2025, 1, 1)
        mock_cert.extensions = []
        mock_cert.dump.return_value = b"cert_bytes"
        mock_sig.signer_cert = mock_cert

        reader = MagicMock()
        reader.embedded_regular_signatures = [mock_sig]
        reader.embedded_timestamp_signatures = []
        reader.root = MagicMock()
        reader.root.get.return_value = None
        status = SimpleNamespace(
            intact=True,
            valid=True,
            trusted=True,
            trust_problem_indic=None,
            revocation_details=None,
            docmdp_ok=True,
            seed_value_ok=True,
            timestamp_validity=None,
            content_timestamp_validity=None,
            validation_time=datetime(2024, 1, 1, tzinfo=UTC),
            signing_cert=SimpleNamespace(),
            error_time_horizon=None,
            signer_reported_dt=None,
            coverage=SimpleNamespace(value=2),
            modification_level=None,
        )
        return reader, mock_sig, status

    def test_validate_uses_trust_status_and_bypasses_legacy_checker(
        self, validator, temp_dir: Path
    ):
        from unittest.mock import mock_open, patch

        pdf_path = temp_dir / "signed.pdf"
        reader, _sig, status = self._reader_and_sig()
        with (
            patch("builtins.open", mock_open(read_data=b"%PDF-1.4")),
            patch("pdfsigner.core.validator.pdf_validator.PdfFileReader", return_value=reader),
            patch(
                "pdfsigner.core.validator.pdf_validator.build_validation_context",
                return_value=MagicMock(),
            ),
            patch(
                "pdfsigner.core.validator.pdf_validator.validate_pdf_signature",
                return_value=status,
            ),
            patch.object(
                validator,
                "_check_revocation_status",
                side_effect=AssertionError("legacy revocation checker must not be used"),
            ),
        ):
            result = validator.validate(pdf_path)

        assert result.is_signed is True
        assert result.signatures[0].status == SignatureStatus.VALID
        assert result.signatures[0].trusted is True
        assert result.signatures[0].revocation_status is None
        assert result.signatures[0].ltv_info is not None
        assert result.signatures[0].ltv_info.pades_level.value == "B-B"
        assert result.signatures[0].ltv_info.reasons
        assert result.all_trusted is True

    def test_validate_reports_revoked_from_pyhanko_details(self, validator, temp_dir: Path):
        from types import SimpleNamespace
        from unittest.mock import mock_open, patch

        pdf_path = temp_dir / "revoked.pdf"
        reader, _sig, status = self._reader_and_sig()
        status.trusted = False
        status.revocation_details = SimpleNamespace(
            revocation_date=datetime(2024, 3, 1, tzinfo=UTC),
            revocation_reason=SimpleNamespace(name="key_compromise", native="key_compromise"),
            ca_revoked=False,
        )
        with (
            patch("builtins.open", mock_open(read_data=b"%PDF-1.4")),
            patch("pdfsigner.core.validator.pdf_validator.PdfFileReader", return_value=reader),
            patch(
                "pdfsigner.core.validator.pdf_validator.build_validation_context",
                return_value=MagicMock(),
            ),
            patch(
                "pdfsigner.core.validator.pdf_validator.validate_pdf_signature",
                return_value=status,
            ),
        ):
            result = validator.validate(pdf_path)

        sig_info = result.signatures[0]
        assert sig_info.status == SignatureStatus.REVOKED
        assert sig_info.trusted is False
        assert sig_info.integrity_ok is True
        assert sig_info.revocation_status == "revoked"
        assert "revoked" in sig_info.status_message.lower()
        assert result.all_valid is False
        assert result.all_trusted is False

    def test_validate_reports_intact_untrusted_not_valid(self, validator, temp_dir: Path):
        from types import SimpleNamespace
        from unittest.mock import mock_open, patch

        pdf_path = temp_dir / "untrusted.pdf"
        reader, _sig, status = self._reader_and_sig()
        status.trusted = False
        status.trust_problem_indic = SimpleNamespace(name="NO_CERTIFICATE_CHAIN_FOUND")
        with (
            patch("builtins.open", mock_open(read_data=b"%PDF-1.4")),
            patch("pdfsigner.core.validator.pdf_validator.PdfFileReader", return_value=reader),
            patch(
                "pdfsigner.core.validator.pdf_validator.build_validation_context",
                return_value=MagicMock(),
            ),
            patch(
                "pdfsigner.core.validator.pdf_validator.validate_pdf_signature",
                return_value=status,
            ),
        ):
            result = validator.validate(pdf_path)

        sig_info = result.signatures[0]
        assert sig_info.status == SignatureStatus.INTACT_UNTRUSTED
        assert sig_info.trusted is False
        assert sig_info.integrity_ok is True
        assert result.all_valid is False
        assert result.all_trusted is False

    def test_validate_revocation_unavailable_is_indeterminate(self, validator, temp_dir: Path):
        from unittest.mock import mock_open, patch

        from pdfsigner.core.validator.validation_context import RevocationInfoUnavailableError

        pdf_path = temp_dir / "hard_fail.pdf"
        reader, _sig, _status = self._reader_and_sig()
        with (
            patch("builtins.open", mock_open(read_data=b"%PDF-1.4")),
            patch("pdfsigner.core.validator.pdf_validator.PdfFileReader", return_value=reader),
            patch(
                "pdfsigner.core.validator.pdf_validator.build_validation_context",
                side_effect=RevocationInfoUnavailableError("no revocation data"),
            ),
        ):
            result = validator.validate(pdf_path)

        sig_info = result.signatures[0]
        assert sig_info.status == SignatureStatus.INDETERMINATE
        assert sig_info.trusted is False
        assert sig_info.integrity_ok is False
        assert "revocation" in sig_info.status_message.lower()
        assert result.all_valid is False
        assert result.all_trusted is False
