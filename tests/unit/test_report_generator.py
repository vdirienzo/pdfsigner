"""
test_report_generator.py - Tests for report generation

Author: Homero Thompson del Lago del Terror

Tests the ValidationReportGenerator for PDF, CSV, and JSON export formats.
"""

import json
from datetime import datetime
from pathlib import Path

import pytest

from pdfsigner.core.reports.report_generator import (
    ReportFormat,
    ReportOptions,
    ValidationReportGenerator,
)
from pdfsigner.core.validator.pdf_validator import (
    LTVInfo,
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)


@pytest.fixture
def sample_signature_valid() -> SignatureInfo:
    """Create a sample valid signature."""
    return SignatureInfo(
        signer_name="John Doe",
        signer_email="john@example.com",
        signing_time=datetime(2024, 1, 15, 10, 30, 0),
        is_timestamp_valid=True,
        certificate_issuer="Test CA",
        certificate_serial="abc123",
        certificate_valid_from=datetime(2023, 1, 1),
        certificate_valid_to=datetime(2025, 12, 31),
        status=SignatureStatus.VALID,
        status_message="Valid signature",
        field_name="Signature1",
        covers_whole_document=True,
        is_modification_allowed=False,
        page_number=1,
    )


@pytest.fixture
def sample_signature_invalid() -> SignatureInfo:
    """Create a sample invalid signature."""
    return SignatureInfo(
        signer_name="Jane Smith",
        signer_email=None,
        signing_time=None,
        is_timestamp_valid=False,
        certificate_issuer="Unknown CA",
        certificate_serial="def456",
        certificate_valid_from=datetime(2020, 1, 1),
        certificate_valid_to=datetime(2021, 12, 31),
        status=SignatureStatus.INVALID,
        status_message="Certificate expired",
        field_name="Signature1",
        covers_whole_document=False,
        is_modification_allowed=True,
        page_number=None,
    )


@pytest.fixture
def validation_result_valid(sample_signature_valid) -> ValidationResult:
    """Create a validation result with valid signature."""
    return ValidationResult(
        file_path=Path("/documents/test_valid.pdf"),
        is_signed=True,
        signature_count=1,
        all_valid=True,
        signatures=[sample_signature_valid],
        error=None,
    )


@pytest.fixture
def validation_result_invalid(sample_signature_invalid) -> ValidationResult:
    """Create a validation result with invalid signature."""
    return ValidationResult(
        file_path=Path("/documents/test_invalid.pdf"),
        is_signed=True,
        signature_count=1,
        all_valid=False,
        signatures=[sample_signature_invalid],
        error=None,
    )


@pytest.fixture
def validation_result_unsigned() -> ValidationResult:
    """Create a validation result for unsigned PDF."""
    return ValidationResult(
        file_path=Path("/documents/test_unsigned.pdf"),
        is_signed=False,
        signature_count=0,
        all_valid=True,
        signatures=[],
        error=None,
    )


@pytest.fixture
def validation_result_error() -> ValidationResult:
    """Create a validation result with error."""
    return ValidationResult(
        file_path=Path("/documents/test_error.pdf"),
        is_signed=False,
        signature_count=0,
        all_valid=False,
        signatures=[],
        error="Failed to read PDF",
    )


@pytest.fixture
def report_generator() -> ValidationReportGenerator:
    """Create a report generator with default options."""
    return ValidationReportGenerator()


def test_generate_pdf_report_single_valid(report_generator, validation_result_valid):
    """Test generating PDF report with single valid signature."""
    results = [validation_result_valid]

    pdf_bytes = report_generator.generate_pdf(results)

    assert isinstance(pdf_bytes, bytes)
    assert len(pdf_bytes) > 0
    assert pdf_bytes.startswith(b"%PDF")  # PDF header


def test_generate_pdf_report_multiple_results(
    report_generator,
    validation_result_valid,
    validation_result_invalid,
    validation_result_unsigned,
):
    """Test generating PDF report with multiple validation results."""
    results = [
        validation_result_valid,
        validation_result_invalid,
        validation_result_unsigned,
    ]

    pdf_bytes = report_generator.generate_pdf(results)

    assert isinstance(pdf_bytes, bytes)
    assert len(pdf_bytes) > 0
    assert pdf_bytes.startswith(b"%PDF")


def test_generate_pdf_report_with_error(report_generator, validation_result_error):
    """Test generating PDF report with error result."""
    results = [validation_result_error]

    pdf_bytes = report_generator.generate_pdf(results)

    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF")


def test_generate_csv_report_single_valid(report_generator, validation_result_valid):
    """Test generating CSV report with single valid signature."""
    results = [validation_result_valid]

    csv_string = report_generator.generate_csv(results)

    assert isinstance(csv_string, str)
    assert "Filename" in csv_string
    assert "Status" in csv_string
    assert "test_valid.pdf" in csv_string
    assert "VALID" in csv_string
    assert "John Doe" in csv_string


def test_generate_csv_report_multiple_results(
    report_generator,
    validation_result_valid,
    validation_result_invalid,
    validation_result_unsigned,
    validation_result_error,
):
    """Test generating CSV report with mixed results."""
    results = [
        validation_result_valid,
        validation_result_invalid,
        validation_result_unsigned,
        validation_result_error,
    ]

    csv_string = report_generator.generate_csv(results)

    assert isinstance(csv_string, str)
    lines = csv_string.strip().split("\n")
    assert len(lines) == 5  # Header + 4 data rows

    assert "test_valid.pdf" in csv_string
    assert "test_invalid.pdf" in csv_string
    assert "test_unsigned.pdf" in csv_string
    assert "test_error.pdf" in csv_string

    assert "VALID" in csv_string
    assert "INVALID" in csv_string
    assert "UNSIGNED" in csv_string
    assert "ERROR" in csv_string


def test_generate_csv_report_fields(report_generator, validation_result_valid):
    """Test CSV report contains all required fields."""
    results = [validation_result_valid]

    csv_string = report_generator.generate_csv(results)

    # Check required columns
    assert "Filename" in csv_string
    assert "Status" in csv_string
    assert "Signed" in csv_string
    assert "Signature Count" in csv_string
    assert "All Valid" in csv_string
    assert "Signer Name" in csv_string
    assert "Signer Email" in csv_string
    assert "Signing Time" in csv_string
    assert "Certificate Valid Until" in csv_string


def test_generate_json_report_single_valid(report_generator, validation_result_valid):
    """Test generating JSON report with single valid signature."""
    results = [validation_result_valid]

    json_string = report_generator.generate_json(results)

    assert isinstance(json_string, str)

    # Parse and validate JSON structure
    data = json.loads(json_string)
    assert "metadata" in data
    assert "summary" in data
    assert "files" in data

    assert data["metadata"]["total_files"] == 1
    assert data["summary"]["signed_files"] == 1
    assert data["summary"]["all_valid"] == 1

    assert len(data["files"]) == 1
    file_data = data["files"][0]
    assert file_data["filename"] == "test_valid.pdf"
    assert file_data["is_signed"] is True
    assert file_data["all_valid"] is True
    assert len(file_data["signatures"]) == 1

    sig_data = file_data["signatures"][0]
    assert sig_data["signer_name"] == "John Doe"
    assert sig_data["signer_email"] == "john@example.com"
    assert sig_data["status"] == "valid"


def test_generate_json_report_multiple_results(
    report_generator,
    validation_result_valid,
    validation_result_invalid,
    validation_result_unsigned,
):
    """Test generating JSON report with multiple results."""
    results = [
        validation_result_valid,
        validation_result_invalid,
        validation_result_unsigned,
    ]

    json_string = report_generator.generate_json(results)
    data = json.loads(json_string)

    assert data["metadata"]["total_files"] == 3
    assert data["summary"]["signed_files"] == 2
    assert data["summary"]["unsigned_files"] == 1
    assert data["summary"]["all_valid"] == 1
    assert data["summary"]["has_issues"] == 1

    assert len(data["files"]) == 3


def test_generate_json_report_with_error(report_generator, validation_result_error):
    """Test JSON report includes error information."""
    results = [validation_result_error]

    json_string = report_generator.generate_json(results)
    data = json.loads(json_string)

    assert data["summary"]["errors"] == 1
    file_data = data["files"][0]
    assert file_data["error"] == "Failed to read PDF"
    assert file_data["is_signed"] is False


def test_report_options_summary_only():
    """Test report generation with summary only option."""
    options = ReportOptions(
        include_summary=True,
        include_details=False,
        include_certificate_info=False,
    )
    generator = ValidationReportGenerator(options)

    assert generator.options.include_summary is True
    assert generator.options.include_details is False
    assert generator.options.include_certificate_info is False


def test_report_options_custom_title():
    """Test report with custom title."""
    custom_title = "Custom Validation Report 2024"
    options = ReportOptions(title=custom_title)
    generator = ValidationReportGenerator(options)

    assert generator.options.title == custom_title


def test_generate_with_format_enum(report_generator, validation_result_valid):
    """Test generate method with ReportFormat enum."""
    results = [validation_result_valid]

    # Test PDF format
    pdf_output = report_generator.generate(results, ReportFormat.PDF)
    assert isinstance(pdf_output, bytes)

    # Test CSV format
    csv_output = report_generator.generate(results, ReportFormat.CSV)
    assert isinstance(csv_output, str)

    # Test JSON format
    json_output = report_generator.generate(results, ReportFormat.JSON)
    assert isinstance(json_output, str)


def test_generate_unsupported_format(report_generator, validation_result_valid):
    """Test that unsupported format raises ValueError."""
    results = [validation_result_valid]

    # Create fake format enum
    class FakeFormat:
        pass

    with pytest.raises(ValueError, match="Unsupported format"):
        report_generator.generate(results, FakeFormat())


def test_csv_report_excel_compatible(report_generator, validation_result_valid):
    """Test CSV report is Excel-compatible (quoted fields)."""
    results = [validation_result_valid]

    csv_string = report_generator.generate_csv(results)

    # Check that fields are quoted (Excel-compatible)
    lines = csv_string.strip().split("\n")
    for line in lines:
        # Each field should be quoted
        assert line.startswith('"')


def test_pdf_report_without_certificate_info(validation_result_valid):
    """Test PDF report generation without certificate details."""
    options = ReportOptions(include_certificate_info=False)
    generator = ValidationReportGenerator(options)

    results = [validation_result_valid]
    pdf_bytes = generator.generate_pdf(results)

    assert isinstance(pdf_bytes, bytes)
    assert pdf_bytes.startswith(b"%PDF")


def test_json_report_signature_with_no_email(report_generator, validation_result_invalid):
    """Test JSON report handles signature without email."""
    results = [validation_result_invalid]

    json_string = report_generator.generate_json(results)
    data = json.loads(json_string)

    sig_data = data["files"][0]["signatures"][0]
    assert sig_data["signer_email"] is None
    assert sig_data["signing_time"] is None


def test_summary_counts_mixed_results(
    report_generator,
    validation_result_valid,
    validation_result_invalid,
    validation_result_unsigned,
    validation_result_error,
):
    """Test summary statistics with mixed validation results."""
    results = [
        validation_result_valid,
        validation_result_invalid,
        validation_result_unsigned,
        validation_result_error,
    ]

    # Generate JSON to easily check summary
    json_string = report_generator.generate_json(results)
    data = json.loads(json_string)

    summary = data["summary"]
    assert summary["total_files"] == 4
    assert summary["signed_files"] == 2
    assert summary["unsigned_files"] == 2
    assert summary["all_valid"] == 1
    assert summary["has_issues"] == 1
    assert summary["errors"] == 1


def _untrusted_signature() -> SignatureInfo:
    return SignatureInfo(
        signer_name="Untrusted Signer",
        signer_email=None,
        signing_time=datetime(2024, 5, 1, 10, 0, tzinfo=__import__("datetime").UTC),
        is_timestamp_valid=False,
        certificate_issuer="Unknown CA",
        certificate_serial="abc123",
        certificate_valid_from=datetime(2023, 1, 1),
        certificate_valid_to=datetime(2025, 1, 1),
        status=SignatureStatus.INTACT_UNTRUSTED,
        status_message="Signature is intact but signer certificate is not trusted",
        field_name="Signature1",
        covers_whole_document=True,
        is_modification_allowed=False,
        page_number=1,
        trusted=False,
        integrity_ok=True,
        trust_problem="NO_CERTIFICATE_CHAIN_FOUND",
    )


def test_untrusted_result_not_labeled_valid_and_reports_new_fields():
    sig = _untrusted_signature()
    result = ValidationResult(
        file_path=Path("/documents/untrusted.pdf"),
        is_signed=True,
        signature_count=1,
        all_valid=False,
        all_trusted=False,
        signatures=[sig],
    )
    generator = ValidationReportGenerator()
    assert generator._result_status_label(result) == "INTACT_UNTRUSTED"
    json_data = json.loads(generator.generate_json([result]))
    file_data = json_data["files"][0]
    assert file_data["all_valid"] is False
    assert file_data["all_trusted"] is False
    sig_data = file_data["signatures"][0]
    assert sig_data["status"] == "intact_untrusted"
    assert sig_data["trusted"] is False
    assert sig_data["integrity_ok"] is True
    assert sig_data["trust_problem"] == "NO_CERTIFICATE_CHAIN_FOUND"
    assert sig_data["revocation_source"] == "revocation not checked"
    assert sig_data["timestamp_trusted"] is False
    assert "validation_time" in sig_data
    assert json_data["summary"]["all_trusted"] == 0
    csv_text = generator.generate_csv([result])
    assert "All Trusted" in csv_text
    assert "revocation not checked" in csv_text
    assert "INTACT_UNTRUSTED" in csv_text
    assert generator.generate_pdf([result]).startswith(b"%PDF")


def test_eidas_report_status_mapping_for_new_statuses():
    from pdfsigner.core.validator.eidas_validator import ValidationStatus
    from pdfsigner.core.validator.validation_report import generate_eidas_report

    def _report(status: SignatureStatus, **overrides):
        sig = SignatureInfo(
            signer_name="Signer",
            signer_email=None,
            signing_time=None,
            is_timestamp_valid=False,
            certificate_issuer="CA",
            certificate_serial="01",
            certificate_valid_from=None,
            certificate_valid_to=None,
            status=status,
            status_message="status message",
            field_name="Signature1",
            covers_whole_document=True,
            is_modification_allowed=False,
            page_number=None,
            **overrides,
        )
        result = ValidationResult(
            file_path=Path("/documents/doc.pdf"),
            is_signed=True,
            signature_count=1,
            all_valid=status == SignatureStatus.VALID,
            all_trusted=status == SignatureStatus.VALID,
            signatures=[sig],
        )
        return generate_eidas_report(result, Path("/documents/doc.pdf"))

    valid = _report(SignatureStatus.VALID)
    assert valid["overall"]["main_indication"] == ValidationStatus.TOTAL_PASSED.value
    assert valid["signatures"][0]["trusted"] is False  # default trust flag preserved in fixture

    untrusted = _report(
        SignatureStatus.INTACT_UNTRUSTED,
        integrity_ok=True,
        trust_problem="NO_CERTIFICATE_CHAIN_FOUND",
    )
    assert untrusted["overall"]["main_indication"] == ValidationStatus.INDETERMINATE.value
    assert untrusted["signatures"][0]["trusted"] is False
    assert untrusted["signatures"][0]["revocation_status"]["source"] == "revocation not checked"

    for status in (SignatureStatus.REVOKED, SignatureStatus.EXPIRED, SignatureStatus.INVALID):
        report = _report(status)
        assert report["overall"]["main_indication"] == ValidationStatus.TOTAL_FAILED.value


def _report_signature(status: SignatureStatus, **overrides) -> SignatureInfo:
    defaults = {
        "signer_name": f"Signer {status.value}",
        "signer_email": None,
        "signing_time": datetime(2024, 5, 1, 10, 0),
        "is_timestamp_valid": status == SignatureStatus.VALID,
        "certificate_issuer": "Test CA",
        "certificate_serial": "abc123",
        "certificate_valid_from": datetime(2023, 1, 1),
        "certificate_valid_to": datetime(2026, 1, 1),
        "status": status,
        "status_message": f"Message for {status.value}",
        "field_name": f"Sig{status.value}",
        "covers_whole_document": True,
        "is_modification_allowed": False,
        "page_number": 1,
        "trusted": status == SignatureStatus.VALID,
        "integrity_ok": status != SignatureStatus.INVALID,
        "trust_anchor": "Test Root CA" if status == SignatureStatus.VALID else None,
        "trust_problem": None if status == SignatureStatus.VALID else "NO_CERTIFICATE_CHAIN_FOUND",
        "revocation_source": "DSS CRL" if status == SignatureStatus.VALID else None,
        "timestamp_trusted": status == SignatureStatus.VALID,
        "validation_time": datetime(2026, 1, 1, 12, 0),
    }
    defaults.update(overrides)
    return SignatureInfo(**defaults)


def test_result_status_label_uses_worst_severity_for_mixed_signatures():
    generator = ValidationReportGenerator()

    def _result(statuses):
        signatures = [_report_signature(status) for status in statuses]
        return ValidationResult(
            file_path=Path("/documents/mixed.pdf"),
            is_signed=True,
            signature_count=len(signatures),
            all_valid=all(status == SignatureStatus.VALID for status in statuses),
            all_trusted=all(status == SignatureStatus.VALID for status in statuses),
            signatures=signatures,
        )

    assert generator._result_status_label(_result([SignatureStatus.VALID])) == "VALID"
    assert (
        generator._result_status_label(
            _result([SignatureStatus.VALID, SignatureStatus.INTACT_UNTRUSTED])
        )
        == "INTACT_UNTRUSTED"
    )
    assert (
        generator._result_status_label(
            _result([SignatureStatus.INTACT_UNTRUSTED, SignatureStatus.INVALID])
        )
        == "INVALID"
    )
    assert (
        generator._result_status_label(_result([SignatureStatus.VALID, SignatureStatus.REVOKED]))
        == "REVOKED"
    )
    assert (
        generator._result_status_label(
            _result(
                [
                    SignatureStatus.INTACT_UNTRUSTED,
                    SignatureStatus.VALID,
                    SignatureStatus.EXPIRED,
                ]
            )
        )
        == "EXPIRED"
    )
    assert (
        generator._result_status_label(
            _result([SignatureStatus.VALID, SignatureStatus.INDETERMINATE])
        )
        == "INDETERMINATE"
    )

    mixed = _result([SignatureStatus.INTACT_UNTRUSTED, SignatureStatus.INVALID])
    assert generator.generate_pdf([mixed]).startswith(b"%PDF")
    csv_text = generator.generate_csv([mixed])
    assert "INVALID" in csv_text
    assert "intact_untrusted" in csv_text  # per-signature status column retained


def test_csv_emits_one_row_per_signature_with_trust_fields():
    import csv
    import io

    sig1 = _report_signature(
        SignatureStatus.VALID,
        signer_name="Alice Trusted",
        trust_anchor="Root A",
        revocation_source="DSS CRL",
        validation_time=datetime(2026, 3, 1, 8, 30),
    )
    sig2 = _report_signature(
        SignatureStatus.INTACT_UNTRUSTED,
        signer_name="Bob Untrusted",
        trusted=False,
        trust_anchor=None,
        trust_problem="NO_CERTIFICATE_CHAIN_FOUND",
        revocation_source=None,
        timestamp_trusted=False,
        validation_time=datetime(2026, 3, 2, 9, 45),
    )
    result = ValidationResult(
        file_path=Path("/documents/multi.pdf"),
        is_signed=True,
        signature_count=2,
        all_valid=False,
        all_trusted=False,
        signatures=[sig1, sig2],
    )
    generator = ValidationReportGenerator()
    csv_text = generator.generate_csv([result])
    rows = list(csv.reader(io.StringIO(csv_text)))
    header = rows[0]
    assert len(rows) == 3
    assert header.index("Signer Name") >= 0
    # Backwards-compatible helper still returns the first row.
    first_row = generator._build_csv_row(result)
    assert [str(value) for value in first_row] == rows[1]

    def row_map(row):
        return dict(zip(header, row, strict=True))

    row1 = row_map(rows[1])
    row2 = row_map(rows[2])
    assert row1["Filename"] == "multi.pdf"
    assert row1["Status"] == "INTACT_UNTRUSTED"
    assert row1["Signature Status"] == "valid"
    assert row1["Signer Name"] == "Alice Trusted"
    assert row1["Trusted"] == "Yes"
    assert row1["Trust Anchor"] == "Root A"
    assert row1["Revocation Source"] == "DSS CRL"
    assert row1["Timestamp Trusted"] == "Yes"
    assert row1["Validation Time"] == "2026-03-01 08:30:00"

    assert row2["Signature Status"] == "intact_untrusted"
    assert row2["Signer Name"] == "Bob Untrusted"
    assert row2["Trusted"] == "No"
    assert row2["Integrity OK"] == "Yes"
    assert row2["Trust Anchor"] == ""
    assert row2["Trust Problem"] == "NO_CERTIFICATE_CHAIN_FOUND"
    assert row2["Revocation Source"] == "revocation not checked"
    assert row2["Timestamp Trusted"] == "No"
    assert row2["Validation Time"] == "2026-03-02 09:45:00"


def test_reports_include_pades_level_and_reasons():
    ltv = LTVInfo(
        pades_level=PAdESLevel.B_LT,
        reasons=[
            "PAdES B-LT: VRI entry and complete revocation information present",
            "Valid and intact signature timestamp found",
        ],
        has_dss=True,
        has_vri_for_signature=True,
        has_complete_revinfo=True,
    )
    sig = SignatureInfo(
        signer_name="PAdES Signer",
        signer_email="signer@example.com",
        signing_time=datetime(2024, 5, 1, 10, 0),
        is_timestamp_valid=True,
        certificate_issuer="Test CA",
        certificate_serial="abc123",
        certificate_valid_from=datetime(2023, 1, 1),
        certificate_valid_to=datetime(2026, 1, 1),
        status=SignatureStatus.VALID,
        status_message="Valid and trusted signature",
        field_name="Signature1",
        covers_whole_document=True,
        is_modification_allowed=False,
        page_number=1,
        trusted=True,
        integrity_ok=True,
        timestamp_trusted=True,
        ltv_info=ltv,
    )
    result = ValidationResult(
        file_path=Path("/documents/pades.pdf"),
        is_signed=True,
        signature_count=1,
        all_valid=True,
        all_trusted=True,
        signatures=[sig],
    )
    generator = ValidationReportGenerator()
    data = json.loads(generator.generate_json([result]))
    sig_data = data["files"][0]["signatures"][0]
    assert sig_data["pades_level"] == "B-LT"
    assert sig_data["pades_reasons"] == ltv.reasons
    assert sig_data["ltv_info"]["reasons"] == ltv.reasons
    assert sig_data["ltv_info"]["has_vri_for_signature"] is True
    assert sig_data["ltv_info"]["has_complete_revinfo"] is True

    csv_text = generator.generate_csv([result])
    assert "PAdES Level" in csv_text
    assert "PAdES Reasons" in csv_text
    assert "B-LT" in csv_text
    assert "VRI entry" in csv_text

    pdf_report = generator.generate_pdf([result])
    assert pdf_report.startswith(b"%PDF")

    from pdfsigner.core.validator.validation_report import generate_eidas_report

    eidas = generate_eidas_report(result, Path("/documents/pades.pdf"))
    eidas_sig = eidas["signatures"][0]
    assert eidas_sig["pades_level"] == "B-LT"
    assert eidas_sig["pades_reasons"] == ltv.reasons
    assert eidas_sig["signature_attributes"]["pades_reasons"] == ltv.reasons
