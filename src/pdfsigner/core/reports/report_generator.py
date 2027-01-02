"""
report_generator.py - Validation report generator

Author: Homero Thompson del Lago del Terror

Generates validation reports in multiple formats (PDF, CSV, JSON) from
ValidationResult data.
"""

import csv
import io
import json
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime

from pdfsigner.core.reports.report_pdf_builder import (
    build_pdf_report,
    result_status_label,
)
from pdfsigner.core.types.report_format import ReportFormat
from pdfsigner.core.validator.pdf_validator import SignatureInfo, ValidationResult


@dataclass
class ReportOptions:
    """Options for report generation."""

    include_summary: bool = True
    include_details: bool = True
    include_certificate_info: bool = True
    title: str = "PDF Validation Report"


class ValidationReportGenerator:
    """
    Generates validation reports in multiple formats.

    Supports PDF (professional layout), CSV (Excel-compatible),
    and JSON (full details) output formats.
    """

    def __init__(self, options: ReportOptions | None = None):
        """
        Initialize report generator.

        Args:
            options: Report generation options. Uses defaults if None.
        """
        self.options = options or ReportOptions()

    def generate(self, results: list[ValidationResult], format: ReportFormat) -> bytes | str:
        """
        Generate report in specified format.

        Args:
            results: List of validation results
            format: Output format (PDF, CSV, JSON)

        Returns:
            Report as bytes (PDF) or string (CSV, JSON)
        """
        if format == ReportFormat.PDF:
            return self.generate_pdf(results)
        elif format == ReportFormat.CSV:
            return self.generate_csv(results)
        elif format == ReportFormat.JSON:
            return self.generate_json(results)
        else:
            raise ValueError(f"Unsupported format: {format}")

    def generate_pdf(self, results: list[ValidationResult]) -> bytes:
        """
        Generate PDF report with professional layout.

        Args:
            results: List of validation results

        Returns:
            PDF report as bytes
        """
        return build_pdf_report(
            results,
            title=self.options.title,
            include_summary=self.options.include_summary,
            include_details=self.options.include_details,
            include_certificate_info=self.options.include_certificate_info,
        )

    # Keep static methods for backward compatibility (used in CSV)
    @staticmethod
    def _result_status_label(result: ValidationResult) -> str:
        """Determine human-readable status label for a validation result."""
        return result_status_label(result)

    _CSV_HEADERS = [
        "Filename",
        "Status",
        "Signed",
        "Signature Count",
        "All Valid",
        "All Trusted",
        "Signer Name",
        "Signer Email",
        "Signing Time",
        "Certificate Valid Until",
        "Signature Status",
        "Trusted",
        "Integrity OK",
        "Trust Anchor",
        "Trust Problem",
        "Revocation Source",
        "Timestamp Trusted",
        "Validation Time",
        "Error",
        "PAdES Level",
        "PAdES Reasons",
    ]

    def _build_csv_row_for_signature(
        self, result: ValidationResult, sig: SignatureInfo | None
    ) -> list:
        """Build one CSV row for a file/signature pair."""
        status = result_status_label(result)
        signer_name = ""
        signer_email = ""
        signing_time = ""
        cert_valid_until = ""
        signature_status = ""
        trusted = ""
        integrity_ok = ""
        trust_anchor = ""
        trust_problem = ""
        revocation_source = ""
        timestamp_trusted = ""
        validation_time = ""
        pades_level = ""
        pades_reasons = ""

        if sig is not None:
            signer_name = sig.signer_name
            signer_email = sig.signer_email or ""
            signing_time = (
                sig.signing_time.strftime("%Y-%m-%d %H:%M:%S") if sig.signing_time else ""
            )
            cert_valid_until = (
                sig.certificate_valid_to.strftime("%Y-%m-%d") if sig.certificate_valid_to else ""
            )
            signature_status = sig.status.value
            trusted = "Yes" if sig.trusted else "No"
            integrity_ok = "Yes" if sig.integrity_ok else "No"
            trust_anchor = sig.trust_anchor or ""
            trust_problem = sig.trust_problem or ""
            revocation_source = sig.revocation_source or "revocation not checked"
            timestamp_trusted = "Yes" if sig.timestamp_trusted else "No"
            validation_time = (
                sig.validation_time.strftime("%Y-%m-%d %H:%M:%S") if sig.validation_time else ""
            )
            if sig.ltv_info is not None:
                pades_level = sig.ltv_info.pades_level.value
                pades_reasons = "; ".join(sig.ltv_info.reasons)

        return [
            result.file_path.name,
            status,
            "Yes" if result.is_signed else "No",
            result.signature_count,
            "Yes" if result.all_valid else "No",
            "Yes" if result.all_trusted else "No",
            signer_name,
            signer_email,
            signing_time,
            cert_valid_until,
            signature_status,
            trusted,
            integrity_ok,
            trust_anchor,
            trust_problem,
            revocation_source,
            timestamp_trusted,
            validation_time,
            result.error or "",
            pades_level,
            pades_reasons,
        ]

    def _build_csv_rows(self, result: ValidationResult) -> list[list]:
        """Build CSV rows, one per signature (or one empty row for unsigned files)."""
        if result.signatures:
            return [self._build_csv_row_for_signature(result, sig) for sig in result.signatures]
        return [self._build_csv_row_for_signature(result, None)]

    def _build_csv_row(self, result: ValidationResult) -> list:
        """Build the first CSV row for a validation result (backwards compatible)."""
        return self._build_csv_rows(result)[0]

    def generate_csv(self, results: list[ValidationResult]) -> str:
        """Generate CSV report (Excel-compatible).

        Args:
            results: List of validation results

        Returns:
            CSV report as string
        """
        output = io.StringIO()
        writer = csv.writer(output, quoting=csv.QUOTE_ALL)
        writer.writerow(self._CSV_HEADERS)

        for result in results:
            for row in self._build_csv_rows(result):
                writer.writerow(row)

        return output.getvalue()

    def generate_json(self, results: list[ValidationResult]) -> str:
        """
        Generate JSON report with full details.

        Args:
            results: List of validation results

        Returns:
            JSON report as string
        """
        files_list: list[dict] = []
        report_data = {
            "metadata": {
                "title": self.options.title,
                "generated_at": datetime.now(UTC).isoformat(),
                "total_files": len(results),
            },
            "summary": self._generate_summary_dict(results),
            "files": files_list,
        }

        for result in results:
            signatures_list: list[dict] = []
            file_data: dict = {
                "file_path": str(result.file_path),
                "filename": result.file_path.name,
                "is_signed": result.is_signed,
                "signature_count": result.signature_count,
                "all_valid": result.all_valid,
                "all_trusted": result.all_trusted,
                "error": result.error,
                "error_code": result.error_code,
                "encrypted": result.encrypted,
                "signatures": signatures_list,
                "document_timestamps": [
                    {
                        "field_name": ts.field_name,
                        "signing_time": ts.signing_time.isoformat() if ts.signing_time else None,
                        "valid": ts.valid,
                        "intact": ts.intact,
                        "trusted": ts.trusted,
                        "status": ts.status.value,
                        "message": ts.message,
                        "validation_time": ts.validation_time.isoformat()
                        if ts.validation_time
                        else None,
                    }
                    for ts in result.document_timestamps
                ],
            }

            for sig in result.signatures:
                ltv = sig.ltv_info
                pades_level = ltv.pades_level.value if ltv is not None else "unknown"
                pades_reasons = list(ltv.reasons) if ltv is not None else []
                ltv_data = None
                if ltv is not None:
                    ltv_data = {
                        "pades_level": pades_level,
                        "reasons": pades_reasons,
                        "has_dss": ltv.has_dss,
                        "has_ocsp_in_dss": ltv.has_ocsp_in_dss,
                        "has_crl_in_dss": ltv.has_crl_in_dss,
                        "has_archive_timestamp": ltv.has_archive_timestamp,
                        "has_vri_for_signature": ltv.has_vri_for_signature,
                        "has_complete_revinfo": ltv.has_complete_revinfo,
                        "archive_timestamp_valid": ltv.archive_timestamp_valid,
                        "archive_timestamp_covers_dss": ltv.archive_timestamp_covers_dss,
                        "archive_timestamp_count": len(ltv.archive_timestamps),
                    }
                sig_data = {
                    "signer_name": sig.signer_name,
                    "signer_email": sig.signer_email,
                    "signing_time": sig.signing_time.isoformat() if sig.signing_time else None,
                    "is_timestamp_valid": sig.is_timestamp_valid,
                    "timestamp_trusted": sig.timestamp_trusted,
                    "certificate": {
                        "issuer": sig.certificate_issuer,
                        "serial": sig.certificate_serial,
                        "valid_from": (
                            sig.certificate_valid_from.isoformat()
                            if sig.certificate_valid_from
                            else None
                        ),
                        "valid_to": (
                            sig.certificate_valid_to.isoformat()
                            if sig.certificate_valid_to
                            else None
                        ),
                    },
                    "status": sig.status.value,
                    "status_message": sig.status_message,
                    "trusted": sig.trusted,
                    "integrity_ok": sig.integrity_ok,
                    "trust_anchor": sig.trust_anchor,
                    "trust_problem": sig.trust_problem,
                    "revocation_source": sig.revocation_source or "revocation not checked",
                    "validation_time": sig.validation_time.isoformat()
                    if sig.validation_time
                    else None,
                    "field_name": sig.field_name,
                    "covers_whole_document": sig.covers_whole_document,
                    "is_modification_allowed": sig.is_modification_allowed,
                    "page_number": sig.page_number,
                    "pades_level": pades_level,
                    "pades_reasons": pades_reasons,
                    "ltv_info": ltv_data,
                }
                signatures_list.append(sig_data)

            files_list.append(file_data)

        return json.dumps(report_data, indent=2)

    def _generate_summary_dict(self, results: list[ValidationResult]) -> dict:
        """Generate summary statistics dictionary."""
        total = len(results)
        signed = sum(1 for r in results if r.is_signed)
        unsigned = total - signed
        all_valid = sum(1 for r in results if r.all_valid and r.is_signed)
        all_trusted = sum(1 for r in results if r.all_trusted and r.is_signed)
        has_issues = signed - all_valid
        errors = sum(1 for r in results if r.error is not None)

        return {
            "total_files": total,
            "signed_files": signed,
            "unsigned_files": unsigned,
            "all_valid": all_valid,
            "all_trusted": all_trusted,
            "has_issues": has_issues,
            "errors": errors,
        }

    def _count_statuses(self, results: list[ValidationResult]) -> dict[str, int]:
        """Count validation results by status."""
        status_counter: Counter[str] = Counter()

        for result in results:
            if result.error:
                status_counter["error"] += 1
            elif not result.is_signed:
                status_counter["unsigned"] += 1
            elif result.all_trusted:
                status_counter["valid"] += 1
            else:
                label = result_status_label(result).lower()
                status_counter[label] += 1

        return dict(status_counter)
