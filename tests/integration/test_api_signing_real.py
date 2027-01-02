"""Real integration tests for server-side API signing."""

from __future__ import annotations

import asyncio
import hashlib
import time
from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from fastapi import status
from pydantic import SecretStr

from pdfsigner.api.config import get_api_settings
from pdfsigner.api.services import signing_service as signing_service_module
from pdfsigner.core.reports.verification_receipt import extract_receipt_qr_payload
from pdfsigner.core.signer.pdf_signer import SigningResult
from pdfsigner.core.signer.qr_verify import verify_qr_payload
from pdfsigner.core.stamp.qr_payload import QRPayload, parse_qr_payload
from pdfsigner.core.validator.post_sign import (
    SignedOutputVerification,
    verify_signed_output,
)
from pdfsigner.core.validator.validation_context import ValidationPolicy
from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus
from tests.fixtures.test_certificates import create_basic_pkcs12

pytestmark = pytest.mark.anyio

TEST_USER_PASSWORD = "pdf-user-secret"  # noqa: S105
TEST_OWNER_PASSWORD = "pdf-owner-secret"  # noqa: S105
WRONG_USER_PASSWORD = "wrong-pdf-secret"  # noqa: S105
P12_PASSWORD = "test123"  # noqa: S105


def _make_pdf_bytes() -> bytes:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=500)
        page.insert_text((48, 64), "API signing integration test")
        return doc.tobytes()
    finally:
        doc.close()


def _make_encrypted_pdf_bytes() -> bytes:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=500)
        page.insert_text((48, 64), "Encrypted API signing test")
        return doc.tobytes(
            encryption=fitz.PDF_ENCRYPT_AES_256,
            owner_pw=TEST_OWNER_PASSWORD,
            user_pw=TEST_USER_PASSWORD,
        )
    finally:
        doc.close()


def _fake_app_settings(tmp_path: Path):
    return SimpleNamespace(
        output_suffix="_signed",
        output_overwrite=False,
        ltv_enabled=False,
        ltv_fail_open=True,
        ltv_ocsp_timeout=10,
        ltv_crl_timeout=30,
        ltv_prefer_ocsp=True,
        auto_verify_after_signing=True,
        default_visible=False,
        default_page="last",
        signature_width_mm=50,
        signature_height_mm=20,
        signature_image_path=None,
        qr_enabled=False,
        qr_position="left",
        signature_template="",
        tsa_url="",
        tsa_username=None,
        tsa_password=None,
        archive_ts_enabled=False,
        archive_ts_auto=False,
        archive_ts_tsa_urls=[],
        nss_db_path=tmp_path / ".nss",
        temp_file_retention_hours=24,
    )


@pytest.fixture
def configured_signing(tmp_path: Path, monkeypatch):
    p12_path, password = create_basic_pkcs12(tmp_path / "signer.p12", password=P12_PASSWORD)
    p12_path.chmod(0o600)
    temp_dir = tmp_path / "api-tmp"
    temp_dir.mkdir()

    settings = get_api_settings()
    monkeypatch.setattr(settings, "signing_backend", "pkcs12")
    monkeypatch.setattr(settings, "pkcs12_path", p12_path)
    monkeypatch.setattr(settings, "pkcs12_password", SecretStr(password))
    monkeypatch.setattr(settings, "pkcs11_pin", None)
    monkeypatch.setattr(settings, "pkcs11_pin_file", None)
    monkeypatch.setattr(settings, "signing_max_concurrency", 1)
    monkeypatch.setattr(settings, "allow_request_pin", False)
    monkeypatch.setattr(settings, "temp_dir", temp_dir)
    app_settings = _fake_app_settings(tmp_path)
    monkeypatch.setattr(signing_service_module, "get_settings", lambda: app_settings)
    monkeypatch.setattr(
        "pdfsigner.core.signer.pdf_signer.get_settings",
        lambda: app_settings,
    )
    return SimpleNamespace(
        p12_path=p12_path,
        password=password,
        temp_dir=temp_dir,
        app_settings=app_settings,
    )


def _unconfigured_signing(tmp_path: Path, monkeypatch):
    temp_dir = tmp_path / "api-tmp"
    temp_dir.mkdir()
    settings = get_api_settings()
    monkeypatch.setattr(settings, "signing_backend", "pkcs11")
    monkeypatch.setattr(settings, "pkcs12_path", None)
    monkeypatch.setattr(settings, "pkcs12_password", None)
    monkeypatch.setattr(settings, "pkcs11_pin", None)
    monkeypatch.setattr(settings, "pkcs11_pin_file", None)
    monkeypatch.setattr(settings, "allow_request_pin", False)
    monkeypatch.setattr(settings, "temp_dir", temp_dir)
    return temp_dir


async def _wait_for_status(client, headers, job_id: str, timeout: float = 10.0) -> dict:
    deadline = time.monotonic() + timeout
    last: dict | None = None
    while time.monotonic() < deadline:
        response = await client.get(f"/api/v1/sign/{job_id}/status", headers=headers)
        assert response.status_code == status.HTTP_200_OK
        last = response.json()
        if last["status"] in ("completed", "failed"):
            return last
        await asyncio.sleep(0.05)
    raise AssertionError(f"Job {job_id} did not finish; last={last}")


async def test_real_pkcs12_sign_verified_download_and_actual_level(
    client, auth_headers, configured_signing: SimpleNamespace, tmp_path: Path
):
    pdf_bytes = _make_pdf_bytes()
    files = {"file": ("document.pdf", pdf_bytes, "application/pdf")}
    response = await client.post(
        "/api/v1/sign/",
        files=files,
        data={"embed_ltv": "false"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    job_id = response.json()["job_id"]

    job_status = await _wait_for_status(client, auth_headers, job_id)
    assert job_status["status"] == "completed", job_status
    assert job_status["verified"] is True
    assert job_status["trusted"] is False
    assert job_status["pades_level"] == "B-B"
    assert job_status["error_code"] is None
    assert job_status["download_url"] == f"/api/v1/sign/{job_id}/download"
    assert any("not trusted" in warning.lower() for warning in job_status["warnings"])

    download = await client.get(job_status["download_url"], headers=auth_headers)
    assert download.status_code == status.HTTP_200_OK
    downloaded = tmp_path / "downloaded.pdf"
    downloaded.write_bytes(download.content)

    verification = await asyncio.to_thread(verify_signed_output, downloaded)
    assert verification.checked is True
    assert verification.valid is True
    assert verification.pades_level == PAdESLevel.B_B
    assert P12_PASSWORD.encode() not in download.content


async def test_encrypted_input_password_wrong_and_missing(
    client, auth_headers, configured_signing: SimpleNamespace, tmp_path: Path
):
    encrypted_pdf = _make_encrypted_pdf_bytes()
    files = {"file": ("encrypted.pdf", encrypted_pdf, "application/pdf")}

    missing = await client.post(
        "/api/v1/sign/",
        files=files,
        data={"embed_ltv": "false"},
        headers=auth_headers,
    )
    assert missing.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert missing.json()["detail"]["error_code"] == "password_required"
    assert TEST_USER_PASSWORD not in missing.text

    wrong = await client.post(
        "/api/v1/sign/",
        files={"file": ("encrypted.pdf", encrypted_pdf, "application/pdf")},
        data={"embed_ltv": "false", "pdf_password": WRONG_USER_PASSWORD},
        headers=auth_headers,
    )
    assert wrong.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert wrong.json()["detail"]["error_code"] == "password_incorrect"
    assert WRONG_USER_PASSWORD not in wrong.text

    assert list(configured_signing.temp_dir.glob("upload_*")) == []

    accepted = await client.post(
        "/api/v1/sign/",
        files={"file": ("encrypted.pdf", encrypted_pdf, "application/pdf")},
        data={"embed_ltv": "false", "pdf_password": TEST_USER_PASSWORD},
        headers=auth_headers,
    )
    assert accepted.status_code == status.HTTP_200_OK, accepted.text
    assert TEST_USER_PASSWORD not in accepted.text
    job_id = accepted.json()["job_id"]
    job_status = await _wait_for_status(client, auth_headers, job_id)
    assert job_status["status"] == "completed", job_status
    assert job_status["error_code"] is None
    assert job_status["verified"] is True
    assert job_status["trusted"] is False
    assert job_status["pades_level"] == "B-B"
    assert job_status["download_url"] == f"/api/v1/sign/{job_id}/download"
    assert any("not trusted" in warning.lower() for warning in job_status["warnings"])
    assert not any("verification skipped" in warning.lower() for warning in job_status["warnings"])

    download = await client.get(job_status["download_url"], headers=auth_headers)
    assert download.status_code == status.HTTP_200_OK
    downloaded = tmp_path / "encrypted_downloaded.pdf"
    downloaded.write_bytes(download.content)
    verification = await asyncio.to_thread(
        verify_signed_output,
        downloaded,
        password=TEST_USER_PASSWORD,
    )
    assert verification.checked is True
    assert verification.valid is True
    assert verification.pades_level == PAdESLevel.B_B


async def test_archive_requires_ltv_page_bounds_and_invalid_tsa_rejected(
    client, auth_headers, configured_signing: SimpleNamespace
):
    pdf_bytes = _make_pdf_bytes()

    archive = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", pdf_bytes, "application/pdf")},
        data={"add_archive_ts": "true", "embed_ltv": "false"},
        headers=auth_headers,
    )
    assert archive.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert archive.json()["detail"]["error_code"] == "archive_requires_ltv"

    bad_page = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", pdf_bytes, "application/pdf")},
        data={"embed_ltv": "false", "signature_page": "2"},
        headers=auth_headers,
    )
    assert bad_page.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert bad_page.json()["detail"]["error_code"] == "page_out_of_range"

    bad_syntax = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", pdf_bytes, "application/pdf")},
        data={"embed_ltv": "false", "signature_page": "middle"},
        headers=auth_headers,
    )
    assert bad_syntax.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert bad_syntax.json()["detail"]["error_code"] == "invalid_page"

    bad_size = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", pdf_bytes, "application/pdf")},
        data={"embed_ltv": "false", "width_mm": "-1"},
        headers=auth_headers,
    )
    assert bad_size.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert bad_size.json()["detail"]["error_code"] == "invalid_dimensions"

    bad_float = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", pdf_bytes, "application/pdf")},
        data={
            "embed_ltv": "false",
            "width_mm": "not-a-number",
            "pdf_password": "secret-password",
        },
        headers=auth_headers,
    )
    assert bad_float.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert bad_float.json()["detail"]["error_code"] == "invalid_dimensions"
    assert "secret-password" not in bad_float.text

    for tsa_url in (
        "ftp://tsa.example.test/tsr",
        "https://user:secret-tsa-pass@tsa.example.test/tsr",
        "http://127.0.0.1:8080/tsr",
        "http://192.168.1.5/tsr",
        "http://localhost/tsr",
        "http://2130706433/tsr",
    ):
        invalid = await client.post(
            "/api/v1/sign/",
            files={"file": ("document.pdf", pdf_bytes, "application/pdf")},
            data={"embed_ltv": "false", "tsa_url": tsa_url},
            headers=auth_headers,
        )
        assert invalid.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY, tsa_url
        assert invalid.json()["detail"]["error_code"] == "invalid_tsa_url"
        assert "secret-tsa-pass" not in invalid.text


async def test_tsa_and_archive_options_forwarded_and_level_from_verification(
    client, auth_headers, configured_signing: SimpleNamespace, monkeypatch
):
    captured: dict = {}

    def fake_create_pkcs12_signer(path, password):
        captured["p12_path"] = path
        captured["p12_password"] = password
        return object()

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            captured["init"] = kwargs

        def sign_pdf(self, **kwargs):
            output = Path(kwargs["output_path"])
            output.write_bytes(_make_pdf_bytes())
            captured["sign"] = kwargs
            return SigningResult(
                success=True,
                input_path=kwargs["input_path"],
                output_path=output,
                field_name=kwargs.get("field_name") or "Signature1",
                verification=SignedOutputVerification(
                    checked=True,
                    signature_field="Signature1",
                    valid=True,
                    trusted=True,
                    pades_level=PAdESLevel.B_T,
                    status=SignatureStatus.VALID,
                    reasons=(),
                    error=None,
                ),
                pades_level=PAdESLevel.B_T,
                warnings=[],
            )

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", fake_create_pkcs12_signer)
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)

    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={
            "embed_ltv": "true",
            "add_archive_ts": "true",
            "tsa_url": "https://8.8.8.8/tsr",
            "field_name": "Signature1",
            "visible_signature": "true",
            "signature_page": "first",
            "width_mm": "61.5",
            "height_mm": "24.5",
        },
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    job_status = await _wait_for_status(client, auth_headers, response.json()["job_id"])

    assert job_status["status"] == "completed", job_status
    assert job_status["verified"] is True
    assert job_status["pades_level"] == "B-T"
    assert captured["p12_path"] == configured_signing.p12_path
    assert captured["p12_password"] == P12_PASSWORD
    lta_handler = captured["init"]["lta_handler"]
    assert lta_handler.tsa_config.url == "https://8.8.8.8/tsr"
    assert lta_handler.tsa_config.username is None
    assert lta_handler.tsa_config.password is None
    sign_kwargs = captured["sign"]
    assert sign_kwargs["field_name"] == "Signature1"
    assert sign_kwargs["embed_ltv"] is True
    assert sign_kwargs["add_archive_ts"] is True
    assert sign_kwargs["archive_ts_tsa_urls"] is None
    assert sign_kwargs["appearance"].width_mm == 61.5
    assert sign_kwargs["appearance"].height_mm == 24.5


async def test_template_position_qr_and_field_forwarded_to_signer(
    client, auth_headers, configured_signing: SimpleNamespace, monkeypatch
):
    from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference

    captured: dict = {}

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            captured["init"] = kwargs

        def sign_pdf(self, **kwargs):
            output = Path(kwargs["output_path"])
            output.write_bytes(_make_pdf_bytes())
            captured["sign"] = kwargs
            return SigningResult(
                success=True,
                input_path=kwargs["input_path"],
                output_path=output,
                field_name=kwargs.get("field_name") or "Sig1",
                verification=SignedOutputVerification(
                    checked=True,
                    signature_field="Sig1",
                    valid=True,
                    trusted=False,
                    pades_level=PAdESLevel.B_B,
                    status=SignatureStatus.INTACT_UNTRUSTED,
                    reasons=(),
                    error=None,
                ),
                pades_level=PAdESLevel.B_B,
                warnings=[],
            )

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)

    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={
            "embed_ltv": "false",
            "signature_template": "minimal",
            "signature_position": "top_right",
            "qr_code": "true",
            "field_name": "Sig1",
            "visible_signature": "true",
            "signature_page": "all",
        },
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    job_status = await _wait_for_status(client, auth_headers, response.json()["job_id"])
    assert job_status["status"] == "completed", job_status
    assert job_status["verified"] is True

    sign_kwargs = captured["sign"]
    assert sign_kwargs["field_name"] == "Sig1"
    appearance = sign_kwargs["appearance"]
    assert appearance.visible is True
    assert appearance.template == "minimal"
    assert appearance.width_mm == 60
    assert appearance.height_mm == 12
    assert appearance.page == "all"
    assert appearance.position_preference is PositionPreference.TOP_RIGHT
    assert appearance.qr_enabled is True


async def test_unknown_template_returns_400_before_job_and_invalid_position_422(
    client, auth_headers, configured_signing: SimpleNamespace
):
    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"embed_ltv": "false", "signature_template": "missing_template_xyz"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_400_BAD_REQUEST, response.text
    detail = response.json()["detail"]
    assert detail["error_code"] == "invalid_template"
    assert "template" in detail["message"].lower()
    assert list(configured_signing.temp_dir.glob("upload_*")) == []

    invalid_position = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"embed_ltv": "false", "signature_position": "custom"},
        headers=auth_headers,
    )
    assert invalid_position.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert invalid_position.json()["detail"]["error_code"] == "invalid_position"
    assert list(configured_signing.temp_dir.glob("upload_*")) == []

    qr_invisible = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={
            "embed_ltv": "false",
            "qr_code": "true",
            "visible_signature": "false",
        },
        headers=auth_headers,
    )
    assert qr_invisible.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert qr_invisible.json()["detail"]["error_code"] == "qr_requires_visible"
    assert list(configured_signing.temp_dir.glob("upload_*")) == []


async def test_tsa_override_handler_withholds_configured_credentials(
    client, auth_headers, configured_signing: SimpleNamespace, monkeypatch
):
    configured = configured_signing.app_settings
    monkeypatch.setattr(configured, "tsa_url", "https://8.8.8.8/configured")
    monkeypatch.setattr(configured, "tsa_username", "configured-tsa-user")
    monkeypatch.setattr(configured, "tsa_password", SecretStr("configured-tsa-secret"))
    captured: dict = {}

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            captured["init"] = kwargs

        def sign_pdf(self, **kwargs):
            output = Path(kwargs["output_path"])
            output.write_bytes(_make_pdf_bytes())
            captured["sign"] = kwargs
            return SigningResult(
                success=True,
                input_path=kwargs["input_path"],
                output_path=output,
                field_name="Signature1",
                verification=SignedOutputVerification(
                    checked=True,
                    signature_field="Signature1",
                    valid=True,
                    trusted=False,
                    pades_level=PAdESLevel.B_B,
                    status=SignatureStatus.INTACT_UNTRUSTED,
                    reasons=(),
                    error=None,
                ),
                pades_level=PAdESLevel.B_B,
                warnings=[],
            )

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)

    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"embed_ltv": "false", "tsa_url": "https://1.1.1.1/override"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    job_status = await _wait_for_status(client, auth_headers, response.json()["job_id"])
    assert job_status["status"] == "completed", job_status
    assert "configured-tsa-secret" not in response.text
    assert "configured-tsa-secret" not in str(job_status)

    handler = captured["init"]["lta_handler"]
    assert handler.tsa_config.url == "https://1.1.1.1/override"
    assert handler.tsa_config.username is None
    assert handler.tsa_config.password is None


async def test_unconfigured_signing_returns_503_without_creating_job(
    client, auth_headers, tmp_path: Path, monkeypatch
):
    temp_dir = _unconfigured_signing(tmp_path, monkeypatch)
    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"embed_ltv": "false"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE
    detail = response.json()["detail"]
    assert detail["error_code"] == "signing_not_configured"
    assert list(temp_dir.glob("upload_*")) == []


async def test_signing_health_reports_backend_and_configured_without_secrets(
    client, configured_signing: SimpleNamespace
):
    response = await client.get("/api/v1/sign/health")
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "signing"
    assert data["backend"] == "pkcs12"
    assert data["signing_backend"] == "pkcs12"
    assert data["configured"] is True
    assert P12_PASSWORD not in response.text
    assert str(configured_signing.p12_path) not in response.text


async def test_real_tsa_failure_reports_stable_code_without_traceback(
    client, auth_headers, configured_signing: SimpleNamespace, monkeypatch
):
    secret = "secret-tsa-token"  # noqa: S105
    monkeypatch.setattr(configured_signing.app_settings, "tsa_url", "https://8.8.8.8/tsr")
    monkeypatch.setattr(configured_signing.app_settings, "tsa_username", "tsa-user")
    monkeypatch.setattr(configured_signing.app_settings, "tsa_password", SecretStr(secret))

    def failing_post(*args, **kwargs):
        raise RuntimeError(f"TSA offline {secret} Traceback (most recent call last):")

    monkeypatch.setattr("requests.post", failing_post)

    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"embed_ltv": "false"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    job_status = await _wait_for_status(client, auth_headers, response.json()["job_id"])

    assert job_status["status"] == "failed"
    assert job_status["error_code"] == "tsa_failed"
    assert job_status["verified"] is False
    assert job_status["pades_level"] is None
    assert job_status["download_url"] is None
    assert "traceback" not in (job_status["error"] or "").lower()
    assert secret not in (job_status["error"] or "")
    assert secret not in " ".join(job_status["warnings"])
    assert "[REDACTED]" in (job_status["error"] or " ".join(job_status["warnings"]))
    assert any(
        "timestamp" in warning.lower() or "tsa" in warning.lower()
        for warning in job_status["warnings"]
    )


async def test_unreadable_probe_is_rejected_with_safe_code_and_cleanup(
    client, auth_headers, configured_signing: SimpleNamespace
):
    malformed = b"%PDF-1.4\n" + b"not-a-real-pdf" * 20
    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("bad.pdf", malformed, "application/pdf")},
        data={"embed_ltv": "false"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_400_BAD_REQUEST
    assert response.json()["detail"]["error_code"] == "invalid_pdf"
    assert list(configured_signing.temp_dir.glob("upload_*")) == []


async def test_request_pin_denied_by_default_and_allowed_when_opted_in(
    client, auth_headers, configured_signing: SimpleNamespace, monkeypatch
):
    denied = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"embed_ltv": "false", "pin": "123456"},
        headers=auth_headers,
    )
    assert denied.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert denied.json()["detail"]["error_code"] == "request_pin_not_allowed"
    assert "123456" not in denied.text

    settings = get_api_settings()
    monkeypatch.setattr(settings, "signing_backend", "pkcs11")
    monkeypatch.setattr(settings, "pkcs11_pin", None)
    monkeypatch.setattr(settings, "pkcs11_pin_file", None)
    monkeypatch.setattr(settings, "allow_request_pin", True)
    monkeypatch.setattr(settings, "host", "127.0.0.1")
    auth_values: list[str] = []

    class FakeNSSHandler:
        def __init__(self, *args, **kwargs):
            pass

        def initialize(self):
            pass

        def connect_token(self, label=None):
            pass

        def authenticate(self, pin):
            auth_values.append(pin)

        def list_certificates(self):
            return []

        def close(self):
            pass

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            output = Path(kwargs["output_path"])
            output.write_bytes(_make_pdf_bytes())
            return SigningResult(
                success=True,
                input_path=kwargs["input_path"],
                output_path=output,
                field_name="Signature1",
                verification=SignedOutputVerification(
                    checked=True,
                    signature_field="Signature1",
                    valid=True,
                    trusted=True,
                    pades_level=PAdESLevel.B_B,
                    status=SignatureStatus.VALID,
                    reasons=(),
                    error=None,
                ),
                pades_level=PAdESLevel.B_B,
            )

    monkeypatch.setattr(signing_service_module, "NSSHandler", FakeNSSHandler)
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)

    allowed = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"embed_ltv": "false", "pin": "654321"},
        headers=auth_headers,
    )
    assert allowed.status_code == status.HTTP_200_OK, allowed.text
    assert "654321" not in allowed.text
    job_status = await _wait_for_status(client, auth_headers, allowed.json()["job_id"])
    assert job_status["status"] == "completed", job_status
    assert auth_values == ["654321"]


# ---------------------------------------------------------------------------
# Per-request uploaded PKCS#12 credentials
# ---------------------------------------------------------------------------
UPLOAD_P12_PASSWORD = "upload-p12-secret"  # noqa: S105


def _upload_p12_bytes(tmp_path: Path, password: str = UPLOAD_P12_PASSWORD) -> bytes:
    path, _ = create_basic_pkcs12(
        tmp_path / "uploaded-client.p12",
        password=password,
        common_name="Uploaded Client Signer",
    )
    return path.read_bytes()


async def test_uploaded_p12_signs_job_without_persisting_secrets(
    client,
    auth_headers,
    configured_signing: SimpleNamespace,
    tmp_path: Path,
    monkeypatch,
):
    from pdfsigner.api.services.signing_service import get_signing_service

    uploaded_p12 = _upload_p12_bytes(tmp_path)
    pdf_bytes = _make_pdf_bytes()
    calls: list[tuple[Path, str]] = []
    original = signing_service_module.create_pkcs12_signer

    def recording_create(path, password):
        calls.append((Path(path), password))
        return original(path, password)

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", recording_create)

    response = await client.post(
        "/api/v1/sign/",
        files={
            "file": ("document.pdf", pdf_bytes, "application/pdf"),
            "p12_file": ("client.p12", uploaded_p12, "application/x-pkcs12"),
        },
        data={"embed_ltv": "false", "p12_password": UPLOAD_P12_PASSWORD},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    assert UPLOAD_P12_PASSWORD not in response.text
    job_id = response.json()["job_id"]

    job_status = await _wait_for_status(client, auth_headers, job_id)
    assert job_status["status"] == "completed", job_status
    assert job_status["verified"] is True
    assert job_status["trusted"] is False
    assert job_status["pades_level"] == "B-B"
    assert UPLOAD_P12_PASSWORD not in str(job_status)

    assert len(calls) == 1
    uploaded_path, uploaded_password = calls[0]
    assert uploaded_path != configured_signing.p12_path
    assert uploaded_path.name.startswith("p12_")
    assert uploaded_password == UPLOAD_P12_PASSWORD
    assert not uploaded_path.exists()
    assert list(configured_signing.temp_dir.glob("p12_*")) == []
    assert list(configured_signing.temp_dir.glob("upload_*")) == []

    job = get_signing_service().get_job(job_id)
    assert job is not None
    job_repr = repr(job)
    assert UPLOAD_P12_PASSWORD not in job_repr
    assert not hasattr(job, "p12_password")

    download = await client.get(job_status["download_url"], headers=auth_headers)
    assert download.status_code == status.HTTP_200_OK
    assert UPLOAD_P12_PASSWORD.encode() not in download.content

    # Server-side credentials still work for subsequent jobs without an upload.
    follow_up = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", pdf_bytes, "application/pdf")},
        data={"embed_ltv": "false"},
        headers=auth_headers,
    )
    assert follow_up.status_code == status.HTTP_200_OK, follow_up.text
    follow_status = await _wait_for_status(client, auth_headers, follow_up.json()["job_id"])
    assert follow_status["status"] == "completed", follow_status


async def test_uploaded_p12_works_without_server_side_pkcs12_configured(
    client,
    auth_headers,
    configured_signing: SimpleNamespace,
    tmp_path: Path,
    monkeypatch,
):
    settings = get_api_settings()
    monkeypatch.setattr(settings, "signing_backend", "pkcs12")
    monkeypatch.setattr(settings, "pkcs12_path", None)
    monkeypatch.setattr(settings, "pkcs12_password", None)
    uploaded_p12 = _upload_p12_bytes(tmp_path)

    response = await client.post(
        "/api/v1/sign/",
        files={
            "file": ("document.pdf", _make_pdf_bytes(), "application/pdf"),
            "p12_file": ("client.p12", uploaded_p12, "application/x-pkcs12"),
        },
        data={"embed_ltv": "false", "p12_password": UPLOAD_P12_PASSWORD},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    job_status = await _wait_for_status(client, auth_headers, response.json()["job_id"])
    assert job_status["status"] == "completed", job_status
    assert list(configured_signing.temp_dir.glob("p12_*")) == []


async def test_uploaded_p12_wrong_or_missing_password_returns_422_without_job(
    client,
    auth_headers,
    configured_signing: SimpleNamespace,
    tmp_path: Path,
    monkeypatch,
):
    from pdfsigner.api.services.signing_service import SigningService

    created: list[str] = []
    original_create_job = SigningService.create_job

    def spy_create_job(self, *args, **kwargs):
        created.append("job")
        return original_create_job(self, *args, **kwargs)

    monkeypatch.setattr(SigningService, "create_job", spy_create_job)
    uploaded_p12 = _upload_p12_bytes(tmp_path)
    pdf_bytes = _make_pdf_bytes()

    missing = await client.post(
        "/api/v1/sign/",
        files={
            "file": ("document.pdf", pdf_bytes, "application/pdf"),
            "p12_file": ("client.p12", uploaded_p12, "application/x-pkcs12"),
        },
        data={"embed_ltv": "false"},
        headers=auth_headers,
    )
    assert missing.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert missing.json()["detail"]["error_code"] == "p12_password_required"

    wrong_secret = "definitely-wrong-p12-secret"  # noqa: S105
    wrong = await client.post(
        "/api/v1/sign/",
        files={
            "file": ("document.pdf", pdf_bytes, "application/pdf"),
            "p12_file": ("client.p12", uploaded_p12, "application/x-pkcs12"),
        },
        data={"embed_ltv": "false", "p12_password": wrong_secret},
        headers=auth_headers,
    )
    assert wrong.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert wrong.json()["detail"]["error_code"] == "signing_credentials_invalid"
    assert wrong_secret not in wrong.text
    assert UPLOAD_P12_PASSWORD not in wrong.text

    password_only = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", pdf_bytes, "application/pdf")},
        data={"embed_ltv": "false", "p12_password": "some-password"},
        headers=auth_headers,
    )
    assert password_only.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert password_only.json()["detail"]["error_code"] == "p12_file_required"

    assert created == []
    assert list(configured_signing.temp_dir.glob("p12_*")) == []
    assert list(configured_signing.temp_dir.glob("upload_*")) == []


async def test_uploaded_p12_conflicts_with_token_backend_and_request_pin(
    client,
    auth_headers,
    configured_signing: SimpleNamespace,
    tmp_path: Path,
    monkeypatch,
):
    uploaded_p12 = _upload_p12_bytes(tmp_path)
    pdf_bytes = _make_pdf_bytes()

    pin_conflict = await client.post(
        "/api/v1/sign/",
        files={
            "file": ("document.pdf", pdf_bytes, "application/pdf"),
            "p12_file": ("client.p12", uploaded_p12, "application/x-pkcs12"),
        },
        data={
            "embed_ltv": "false",
            "p12_password": UPLOAD_P12_PASSWORD,
            "pin": "654321",
        },
        headers=auth_headers,
    )
    assert pin_conflict.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert pin_conflict.json()["detail"]["error_code"] == "conflicting_credentials"
    assert UPLOAD_P12_PASSWORD not in pin_conflict.text
    assert "654321" not in pin_conflict.text

    settings = get_api_settings()
    monkeypatch.setattr(settings, "signing_backend", "pkcs11")
    token_conflict = await client.post(
        "/api/v1/sign/",
        files={
            "file": ("document.pdf", pdf_bytes, "application/pdf"),
            "p12_file": ("client.p12", uploaded_p12, "application/x-pkcs12"),
        },
        data={"embed_ltv": "false", "p12_password": UPLOAD_P12_PASSWORD},
        headers=auth_headers,
    )
    assert token_conflict.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert token_conflict.json()["detail"]["error_code"] == "conflicting_credentials"
    assert list(configured_signing.temp_dir.glob("p12_*")) == []
    assert list(configured_signing.temp_dir.glob("upload_*")) == []


async def test_uploaded_p12_size_limit_rejects_and_cleans_up(
    client,
    auth_headers,
    configured_signing: SimpleNamespace,
    tmp_path: Path,
):
    from pdfsigner.core.certificate.pkcs12_certificate import MAX_PKCS12_BYTES

    oversized = b"\x30" * (MAX_PKCS12_BYTES + 1)
    response = await client.post(
        "/api/v1/sign/",
        files={
            "file": ("document.pdf", _make_pdf_bytes(), "application/pdf"),
            "p12_file": ("big.p12", oversized, "application/x-pkcs12"),
        },
        data={"embed_ltv": "false", "p12_password": UPLOAD_P12_PASSWORD},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_413_REQUEST_ENTITY_TOO_LARGE
    assert response.json()["detail"]["error_code"] == "p12_too_large"
    assert UPLOAD_P12_PASSWORD not in response.text
    assert list(configured_signing.temp_dir.glob("p12_*")) == []
    assert list(configured_signing.temp_dir.glob("upload_*")) == []


def _patch_trusted_p12_ca(monkeypatch, configured_signing, tmp_path: Path) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.serialization import pkcs12

    data = configured_signing.p12_path.read_bytes()
    key, cert, _cas = pkcs12.load_key_and_certificates(
        data,
        configured_signing.password.encode(),
    )
    assert key is not None and cert is not None
    ca_dir = tmp_path / "trusted_ca"
    ca_dir.mkdir(parents=True, exist_ok=True)
    (ca_dir / "signer.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    settings = SimpleNamespace(
        validation_custom_ca_dir=str(ca_dir),
        validation_use_system_trust_store=False,
        validation_allow_network=False,
        validation_revocation_mode="soft-fail",
        validation_network_timeout=10,
        eidas_enabled=False,
        argentine_compliance_enabled=False,
    )
    monkeypatch.setattr(
        "pdfsigner.core.validator.pdf_validator.get_settings",
        lambda: settings,
    )


async def test_receipt_true_generates_separate_scope_file_receipt(
    client,
    auth_headers,
    configured_signing: SimpleNamespace,
    tmp_path: Path,
    monkeypatch,
):
    _patch_trusted_p12_ca(monkeypatch, configured_signing, tmp_path)
    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"embed_ltv": "false", "receipt": "true"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    job_id = response.json()["job_id"]
    job_status = await _wait_for_status(client, auth_headers, job_id)
    assert job_status["status"] == "completed", job_status
    assert job_status["verified"] is True
    assert job_status["trusted"] is True
    assert job_status["receipt_available"] is True
    assert job_status["receipt_url"] == f"/api/v1/sign/{job_id}/receipt"
    assert P12_PASSWORD not in str(job_status)

    signed_response = await client.get(job_status["download_url"], headers=auth_headers)
    assert signed_response.status_code == status.HTTP_200_OK
    receipt_response = await client.get(job_status["receipt_url"], headers=auth_headers)
    assert receipt_response.status_code == status.HTTP_200_OK
    assert receipt_response.headers["content-type"].startswith("application/pdf")
    assert receipt_response.content.startswith(b"%PDF")
    assert P12_PASSWORD.encode() not in receipt_response.content

    signed_path = tmp_path / "api_signed.pdf"
    receipt_path = tmp_path / "api_receipt.pdf"
    signed_path.write_bytes(signed_response.content)
    receipt_path.write_bytes(receipt_response.content)

    import fitz

    with fitz.open(receipt_path) as doc:
        assert doc.page_count == 1
        text = " ".join(" ".join(page.get_text() for page in doc).split())
    signed_sha = hashlib.sha256(signed_response.content).hexdigest()
    assert "Test Signer" in text
    assert "TRUSTED" in text
    assert "VERIFIED" in text
    assert signed_sha in "".join(text.split()).lower()

    payload_uri = extract_receipt_qr_payload(receipt_path)
    assert payload_uri is not None
    payload = parse_qr_payload(payload_uri)
    assert isinstance(payload, QRPayload)
    assert payload.scope == "file"
    assert payload.digest_bytes == hashlib.sha256(signed_response.content).digest()
    report = await asyncio.to_thread(
        verify_qr_payload,
        signed_path,
        payload,
        None,
        policy=ValidationPolicy(use_system_roots=False, allow_network=False),
    )
    assert report.scope == "file"
    assert report.file_hash_matches is True
    assert report.qr_matches_signature is True
    assert report.signature_valid is True
    assert report.verified is True

    signed_again = await client.get(job_status["download_url"], headers=auth_headers)
    assert signed_again.status_code == status.HTTP_200_OK
    assert signed_again.content == signed_response.content


async def test_receipt_false_has_no_receipt_download(
    client, auth_headers, configured_signing: SimpleNamespace
):
    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"embed_ltv": "false"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    job_id = response.json()["job_id"]
    job_status = await _wait_for_status(client, auth_headers, job_id)
    assert job_status["status"] == "completed", job_status
    assert job_status["receipt_available"] is False
    assert job_status.get("receipt_url") is None

    receipt = await client.get(f"/api/v1/sign/{job_id}/receipt", headers=auth_headers)
    assert receipt.status_code == status.HTTP_404_NOT_FOUND
    assert receipt.json()["detail"] == "Verification receipt is not available for this job"


async def test_encrypted_receipt_uses_request_password_without_leaking(
    client, auth_headers, configured_signing: SimpleNamespace, tmp_path: Path
):
    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("encrypted.pdf", _make_encrypted_pdf_bytes(), "application/pdf")},
        data={
            "embed_ltv": "false",
            "pdf_password": TEST_USER_PASSWORD,
            "receipt": "true",
        },
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    job_id = response.json()["job_id"]
    job_status = await _wait_for_status(client, auth_headers, job_id)
    assert job_status["status"] == "completed", job_status
    assert job_status["verified"] is True
    assert job_status["receipt_available"] is True
    assert TEST_USER_PASSWORD not in str(job_status)
    assert TEST_USER_PASSWORD not in response.text

    signed_response = await client.get(job_status["download_url"], headers=auth_headers)
    receipt_response = await client.get(job_status["receipt_url"], headers=auth_headers)
    assert receipt_response.status_code == status.HTTP_200_OK
    assert TEST_USER_PASSWORD.encode() not in receipt_response.content
    import fitz

    receipt_path = tmp_path / "encrypted_receipt.pdf"
    receipt_path.write_bytes(receipt_response.content)
    with fitz.open(receipt_path) as doc:
        text = " ".join(" ".join(page.get_text() for page in doc).split())
    assert "Encrypted PDF" in text
    assert TEST_USER_PASSWORD not in text
    payload_uri = extract_receipt_qr_payload(receipt_path)
    assert payload_uri is not None
    signed_path = tmp_path / "encrypted_signed.pdf"
    signed_path.write_bytes(signed_response.content)
    report = await asyncio.to_thread(
        verify_qr_payload,
        signed_path,
        payload_uri,
        TEST_USER_PASSWORD,
        policy=ValidationPolicy(use_system_roots=False, allow_network=False),
    )
    assert report.scope == "file"
    assert report.encrypted is True
    assert report.file_hash_matches is True
    assert report.qr_matches_signature is True
    assert report.signature_intact is True


async def test_receipt_not_generated_on_verification_failure(
    client,
    auth_headers,
    configured_signing: SimpleNamespace,
    tmp_path: Path,
    monkeypatch,
):
    unsigned_pdf = _make_pdf_bytes()

    class UnsignedPDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            output = Path(kwargs["output_path"])
            output.write_bytes(unsigned_pdf)
            return SigningResult(
                success=True,
                input_path=kwargs["input_path"],
                output_path=output,
                warnings=[],
            )

    monkeypatch.setattr(signing_service_module, "PDFSigner", UnsignedPDFSigner)
    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"embed_ltv": "false", "receipt": "true"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    job_id = response.json()["job_id"]
    job_status = await _wait_for_status(client, auth_headers, job_id)
    assert job_status["status"] == "failed", job_status
    assert job_status["error_code"] == "verification_failed"
    assert job_status["verified"] is False
    assert job_status["receipt_available"] is False
    assert job_status.get("receipt_url") is None
    receipt = await client.get(f"/api/v1/sign/{job_id}/receipt", headers=auth_headers)
    assert receipt.status_code == status.HTTP_400_BAD_REQUEST
    assert not list(configured_signing.temp_dir.glob("*receipt*"))


async def test_untrusted_receipt_reflects_not_trusted_state_honestly(
    client, auth_headers, configured_signing: SimpleNamespace, tmp_path: Path
):
    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("document.pdf", _make_pdf_bytes(), "application/pdf")},
        data={"embed_ltv": "false", "receipt": "true"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK, response.text
    job_id = response.json()["job_id"]
    job_status = await _wait_for_status(client, auth_headers, job_id)
    assert job_status["status"] == "completed", job_status
    assert job_status["verified"] is True
    assert job_status["trusted"] is False
    assert job_status["receipt_available"] is True
    assert any("not trusted" in warning.lower() for warning in job_status["warnings"])

    signed_response = await client.get(job_status["download_url"], headers=auth_headers)
    receipt_response = await client.get(job_status["receipt_url"], headers=auth_headers)
    assert receipt_response.status_code == status.HTTP_200_OK
    assert P12_PASSWORD.encode() not in receipt_response.content
    receipt_path = tmp_path / "untrusted_receipt.pdf"
    receipt_path.write_bytes(receipt_response.content)
    signed_path = tmp_path / "untrusted_signed.pdf"
    signed_path.write_bytes(signed_response.content)

    import fitz

    with fitz.open(receipt_path) as doc:
        flat = " ".join(" ".join(page.get_text() for page in doc).split())
    compact = "".join(flat.split())
    assert "NOT TRUSTED" in flat
    assert "NOT VERIFIED" in flat
    assert "TRUSTED" not in flat.replace("NOT TRUSTED", "")
    assert "VERIFIED" not in flat.replace("NOT VERIFIED", "")
    assert "Signer certificate is not trusted" in flat
    assert hashlib.sha256(signed_response.content).hexdigest() in compact.lower()

    payload_uri = extract_receipt_qr_payload(receipt_path)
    assert payload_uri is not None
    payload = parse_qr_payload(payload_uri)
    assert isinstance(payload, QRPayload)
    assert payload.scope == "file"
    report = await asyncio.to_thread(
        verify_qr_payload,
        signed_path,
        payload,
        None,
        policy=ValidationPolicy(use_system_roots=False, allow_network=False),
    )
    assert report.scope == "file"
    assert report.file_hash_matches is True
    assert report.qr_matches_signature is True
    assert report.signature_intact is True
    assert report.signature_trusted is False
    assert report.signature_valid is False
    assert report.verified is False
