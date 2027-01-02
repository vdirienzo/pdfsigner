"""Tests for CLI --receipt generation, reports and dry-run behavior."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import fitz
import pytest

from pdfsigner.cli.sign import _generate_receipts_for_result, _sign_dry_run, _sign_real
from pdfsigner.core.reports.verification_receipt import extract_receipt_qr_payload
from pdfsigner.core.signer.pdf_signer import PDFSigner, SigningResult
from pdfsigner.core.signer.qr_verify import verify_qr_payload
from pdfsigner.core.stamp.qr_payload import QRPayload, parse_qr_payload
from pdfsigner.core.validator.post_sign import SignedOutputVerification
from pdfsigner.core.validator.validation_context import ValidationPolicy
from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus
from tests.fixtures.test_certificates import create_basic_pkcs12

OFFLINE_POLICY = ValidationPolicy(use_system_roots=False, allow_network=False)
P12_PASSWORD = "cli-receipt-p12-secret"  # noqa: S105
PDF_USER_PASSWORD = "cli-receipt-pdf-user"  # noqa: S105
PDF_OWNER_PASSWORD = "cli-receipt-pdf-owner"  # noqa: S105


def _make_pdf(path: Path, *, encrypted: bool = False) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=600)
        page.insert_text((72, 72), "CLI receipt test document")
        if encrypted:
            doc.save(
                str(path),
                encryption=fitz.PDF_ENCRYPT_AES_256,
                owner_pw=PDF_OWNER_PASSWORD,
                user_pw=PDF_USER_PASSWORD,
            )
        else:
            doc.save(str(path))
    finally:
        doc.close()
    return path


def _settings(**overrides):
    values = {
        "output_suffix": "_signed",
        "output_overwrite": False,
        "ltv_enabled": False,
        "ltv_fail_open": True,
        "ltv_ocsp_timeout": 10,
        "ltv_crl_timeout": 30,
        "ltv_prefer_ocsp": True,
        "archive_ts_enabled": False,
        "archive_ts_auto": False,
        "tsa_url": "",
        "tsa_username": None,
        "tsa_password": None,
        "archive_ts_tsa_urls": [],
        "dry_run": False,
        "default_visible": False,
        "default_page": "last",
        "signature_width_mm": 50,
        "signature_height_mm": 20,
        "signature_image_path": None,
        "qr_enabled": False,
        "qr_position": "left",
        "signature_template": "",
        "signature_position": "auto",
        "auto_verify_after_signing": True,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _args(
    p12: Path,
    password_file: Path,
    *,
    receipt: bool = True,
    report: Path | None = None,
) -> SimpleNamespace:
    return SimpleNamespace(
        p12=p12,
        password_file=password_file,
        password_stdin=False,
        cert=None,
        page=None,
        visible=False,
        qr_code=None,
        template=None,
        position=None,
        tsa_url=None,
        output_dir=None,
        report=report,
        receipt=receipt,
        no_ltv=True,
        reason=None,
        location=None,
        contact=None,
        overwrite=False,
        field=None,
        scan_phi=False,
    )


def _patch_environment(monkeypatch: pytest.MonkeyPatch, settings=None) -> None:
    source = settings or _settings()
    monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: source)
    monkeypatch.setattr("pdfsigner.core.signer.pdf_signer.get_settings", lambda: source)
    monkeypatch.setattr(
        "pdfsigner.cli.sign.create_lta_handler_from_settings",
        lambda *args, **kwargs: None,
    )
    monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
    monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)
    validator_settings = SimpleNamespace(
        validation_custom_ca_dir="",
        validation_use_system_trust_store=False,
        validation_allow_network=False,
        validation_revocation_mode="soft-fail",
        validation_network_timeout=10,
        eidas_enabled=False,
        argentine_compliance_enabled=False,
    )
    monkeypatch.setattr(
        "pdfsigner.core.validator.pdf_validator.get_settings",
        lambda: validator_settings,
    )


@pytest.fixture
def p12_bundle(tmp_path: Path) -> tuple[Path, Path, str]:
    p12_path, password = create_basic_pkcs12(
        tmp_path / "receipt-signer.p12",
        password=P12_PASSWORD,
        common_name="CLI Receipt Signer",
    )
    password_file = tmp_path / "p12-password.txt"
    password_file.write_text(password + "\n", encoding="utf-8")
    return p12_path, password_file, password


def test_cli_real_sign_receipt_creates_sibling_report_and_scope_file_qr(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys, p12_bundle
) -> None:
    p12_path, password_file, p12_password = p12_bundle
    pdf = _make_pdf(tmp_path / "document.pdf")
    report_path = tmp_path / "report.json"
    _patch_environment(monkeypatch)

    args = _args(p12_path, password_file, receipt=True, report=report_path)
    assert _sign_real(args, [pdf]) == 0

    output = tmp_path / "document_signed.pdf"
    receipt = tmp_path / "document_signed_receipt.pdf"
    assert output.is_file()
    assert receipt.is_file()
    assert "document_signed_receipt.pdf" in capsys.readouterr().out

    signed_bytes = output.read_bytes()
    payload_uri = extract_receipt_qr_payload(receipt)
    assert payload_uri is not None
    payload = parse_qr_payload(payload_uri)
    assert isinstance(payload, QRPayload)
    assert payload.scope == "file"
    assert payload.digest_bytes == __import__("hashlib").sha256(signed_bytes).digest()

    report = verify_qr_payload(output, payload, policy=OFFLINE_POLICY)
    assert report.scope == "file"
    assert report.file_hash_matches is True
    assert report.hash_matches is True
    assert report.qr_matches_signature is True
    assert report.signature_intact is True
    assert report.verified is False  # self-signed certificate is intact but untrusted

    with fitz.open(receipt) as receipt_doc:
        receipt_text = " ".join(receipt_doc[0].get_text().split())
    assert "CLI Receipt Signer" in receipt_text
    assert "NOT TRUSTED" in receipt_text
    assert "NOT VERIFIED" in receipt_text
    assert p12_password not in receipt_text
    assert p12_password.encode() not in receipt.read_bytes()

    data = json.loads(report_path.read_text(encoding="utf-8"))
    entry = data["files"][0]
    assert entry["success"] is True
    assert entry["receipt_path"] == str(receipt)
    assert entry["receipt"] == str(receipt)
    assert output.read_bytes() == signed_bytes


def test_cli_encrypted_sign_receipt_uses_collected_pdf_password(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys, p12_bundle
) -> None:
    p12_path, password_file, p12_password = p12_bundle
    pdf = _make_pdf(tmp_path / "locked.pdf", encrypted=True)
    report_path = tmp_path / "report.json"
    _patch_environment(monkeypatch)
    monkeypatch.setattr(
        "pdfsigner.cli.sign.collect_pdf_passwords",
        lambda files, **kwargs: ({pdf.resolve(): PDF_USER_PASSWORD}, {}),
    )

    args = _args(p12_path, password_file, receipt=True, report=report_path)
    assert _sign_real(args, [pdf]) == 0

    output = tmp_path / "locked_signed.pdf"
    receipt = tmp_path / "locked_signed_receipt.pdf"
    assert output.is_file() and receipt.is_file()
    receipt_bytes = receipt.read_bytes()
    assert PDF_USER_PASSWORD.encode() not in receipt_bytes
    assert p12_password.encode() not in receipt_bytes

    payload_uri = extract_receipt_qr_payload(receipt)
    assert payload_uri is not None
    payload = parse_qr_payload(payload_uri)
    assert isinstance(payload, QRPayload)
    report = verify_qr_payload(
        output,
        payload,
        PDF_USER_PASSWORD,
        policy=OFFLINE_POLICY,
    )
    assert report.scope == "file"
    assert report.encrypted is True
    assert report.file_hash_matches is True
    assert report.qr_matches_signature is True
    assert report.signature_intact is True

    with fitz.open(receipt) as doc:
        receipt_text = " ".join(" ".join(page.get_text() for page in doc).split())
    assert "Encrypted PDF" in receipt_text
    assert "yes" in receipt_text
    assert PDF_USER_PASSWORD not in receipt_text
    assert PDF_USER_PASSWORD not in capsys.readouterr().out
    data = json.loads(report_path.read_text(encoding="utf-8"))
    assert data["files"][0]["receipt_path"] == str(receipt)


def test_cli_receipt_failure_is_nonfatal_warning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys, p12_bundle
) -> None:
    p12_path, password_file, _password = p12_bundle
    pdf = _make_pdf(tmp_path / "document.pdf")
    report_path = tmp_path / "report.json"
    _patch_environment(monkeypatch)

    def failing_receipt(*args, **kwargs):
        raise ValueError("receipt boom")

    monkeypatch.setattr("pdfsigner.cli.sign.build_verification_receipt", failing_receipt)
    args = _args(p12_path, password_file, receipt=True, report=report_path)

    assert _sign_real(args, [pdf]) == 0
    output = tmp_path / "document_signed.pdf"
    assert output.is_file()
    assert not (tmp_path / "document_signed_receipt.pdf").exists()
    out = capsys.readouterr().out
    assert "receipt boom" in out
    data = json.loads(report_path.read_text(encoding="utf-8"))
    entry = data["files"][0]
    assert entry["success"] is True
    assert entry["receipt_path"] is None
    assert any("receipt could not be generated" in w.lower() for w in entry["warnings"])
    assert any("receipt boom" in w for w in entry["warnings"])


def test_cli_receipt_skipped_when_verification_missing_or_unchecked(
    tmp_path: Path,
) -> None:
    pdf = _make_pdf(tmp_path / "unverified.pdf")
    output = tmp_path / "unverified_signed.pdf"
    output.write_bytes(b"%PDF-1.4 simulated")
    result = SimpleNamespace(
        success=True,
        input_path=pdf,
        output_path=output,
        warnings=[],
        verification=SignedOutputVerification(
            checked=False,
            signature_field="Signature1",
            valid=False,
            trusted=False,
            pades_level=PAdESLevel.UNKNOWN,
            status=SignatureStatus.UNKNOWN,
            reasons=("skipped",),
            error="encrypted_pdf",
        ),
        receipt_path=None,
    )
    batch = SimpleNamespace(results=[result])
    args = SimpleNamespace(receipt=True)
    _generate_receipts_for_result(args, batch, {}, input_files=[pdf])
    assert result.receipt_path is None
    assert not (tmp_path / "unverified_signed_receipt.pdf").exists()
    assert any("signature was not verified" in w for w in result.warnings)


def test_cli_dry_run_receipt_is_skipped_with_warning_and_report_nulls(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from pdfsigner.core.mock import MockBatchManager

    pdf = _make_pdf(tmp_path / "dry.pdf")
    report_path = tmp_path / "dry-report.json"
    settings = _settings(dry_run=False)
    _patch_environment(monkeypatch, settings)
    monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
    monkeypatch.setattr("pdfsigner.core.mock.mock_batch.time.sleep", lambda _s: None)
    original_init = MockBatchManager.__init__

    def fast_init(self, *a, **k):
        original_init(self, *a, **k)
        self.delay = 0.0

    monkeypatch.setattr(MockBatchManager, "__init__", fast_init)
    args = _args(
        tmp_path / "unused.p12",
        tmp_path / "unused.txt",
        receipt=True,
        report=report_path,
    )
    args.p12 = None
    args.password_file = None
    args.output_dir = None

    assert _sign_dry_run(args, [pdf]) == 0
    assert (tmp_path / "dry_signed.pdf").exists()
    assert not (tmp_path / "dry_signed_receipt.pdf").exists()
    out = capsys.readouterr().out
    assert "Verification receipt skipped: dry-run mode" in out

    data = json.loads(report_path.read_text(encoding="utf-8"))
    entry = data["files"][0]
    assert entry["receipt_path"] is None
    assert entry["receipt"] is None
    assert any("Verification receipt skipped: dry-run mode" in w for w in entry["warnings"])


def test_parser_forwards_receipt_flag(monkeypatch, tmp_path: Path) -> None:
    from pdfsigner.main import main

    captured: dict[str, object] = {}

    def fake_cmd_sign(args):
        captured["receipt"] = args.receipt
        return 0

    monkeypatch.setattr("pdfsigner.main.cmd_sign", fake_cmd_sign)
    with patch.object(
        sys,
        "argv",
        ["pdfsigner", "sign", str(tmp_path / "document.pdf"), "--receipt"],
    ):
        assert main() == 0
    assert captured["receipt"] is True


def test_report_path_cannot_overwrite_generated_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys
) -> None:
    from pdfsigner.cli.sign import _report_collision, _write_report_if_requested
    from pdfsigner.core.signer.batch_manager import BatchResult

    pdf = _make_pdf(tmp_path / "document.pdf")
    output = tmp_path / "document_signed.pdf"
    receipt = tmp_path / "document_signed_receipt.pdf"
    output.write_bytes(b"%PDF-1.4 signed")
    receipt_bytes = b"%PDF-1.4 generated receipt bytes"
    receipt.write_bytes(receipt_bytes)
    result = BatchResult(
        total=1,
        successful=1,
        failed=0,
        results=[
            SigningResult(
                success=True,
                input_path=pdf,
                output_path=output,
                receipt_path=receipt,
            )
        ],
    )
    assert _report_collision(receipt, result, [pdf]) == (
        f"Report path {receipt} collides with receipt file {receipt}"
    )
    errors: list[str] = []
    monkeypatch.setattr(
        "pdfsigner.cli.sign.logger.error",
        lambda message: errors.append(str(message)),
    )
    args = SimpleNamespace(report=receipt)
    assert _write_report_if_requested(args, result, dry_run=False, input_files=[pdf]) is False
    assert errors and "receipt" in errors[0]
    assert receipt.read_bytes() == receipt_bytes
    capsys.readouterr()


def test_receipt_path_cannot_overwrite_report_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys, p12_bundle
) -> None:
    p12_path, password_file, _password = p12_bundle
    pdf = _make_pdf(tmp_path / "document.pdf")
    report_path = tmp_path / "document_signed_receipt.pdf"
    _patch_environment(monkeypatch)

    args = _args(p12_path, password_file, receipt=True, report=report_path)
    assert _sign_real(args, [pdf]) == 0

    output = tmp_path / "document_signed.pdf"
    assert output.is_file()
    assert report_path.is_file()
    data = json.loads(report_path.read_text(encoding="utf-8"))
    entry = data["files"][0]
    assert entry["success"] is True
    assert entry["receipt_path"] is None
    assert entry["receipt"] is None
    assert any("path collides with the report path" in warning for warning in entry["warnings"])
    out = capsys.readouterr().out
    assert "report path" in out
    assert output.read_bytes().startswith(b"%PDF")
