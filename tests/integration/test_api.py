"""
Integration tests for PDFSigner REST API.

Tests all API endpoints with authentication, validation, and error handling.
Uses httpx for async testing and mocks for external dependencies.

Run with:
    uv run pytest tests/integration/test_api.py -v
    uv run pytest tests/integration/test_api.py -v --cov=src/pdfsigner/api
"""

import tempfile
from datetime import UTC, timedelta
from pathlib import Path
from unittest.mock import Mock, patch
from urllib.parse import unquote

import httpx
import pytest
from fastapi import status
from httpx import ASGITransport
from pydantic import SecretStr

from pdfsigner.api.config import get_api_settings
from pdfsigner.api.main import app
from pdfsigner.api.middleware.auth import create_access_token

# Mark all tests in this module as anyio (use anyio for async support)
pytestmark = pytest.mark.anyio


# --- Fixtures ---


@pytest.fixture
def api_settings():
    """Get API settings for tests."""
    settings = get_api_settings()
    # Override for testing
    settings.api_keys = ["test-api-key-123"]
    return settings


@pytest.fixture(autouse=True)
def _configure_api_signing(tmp_path, monkeypatch):
    """Provide configured PKCS#12 settings and avoid parsing dummy P12 files."""
    p12 = tmp_path / "dummy.p12"
    p12.write_bytes(b"dummy")
    p12.chmod(0o600)
    temp_dir = tmp_path / "api-tmp"
    temp_dir.mkdir()
    settings = get_api_settings()
    monkeypatch.setattr(settings, "signing_backend", "pkcs12")
    monkeypatch.setattr(settings, "pkcs12_path", p12)
    monkeypatch.setattr(settings, "pkcs12_password", SecretStr("test"))
    monkeypatch.setattr(settings, "signing_max_concurrency", 1)
    monkeypatch.setattr(settings, "allow_request_pin", False)
    monkeypatch.setattr(settings, "temp_dir", temp_dir)
    monkeypatch.setattr(
        "pdfsigner.api.services.signing_service.create_pkcs12_signer",
        lambda path, password: Mock(),
    )


@pytest.fixture
async def client():
    """
    Create async HTTP client for testing.

    Uses httpx.AsyncClient with ASGITransport for async support.
    """
    transport = ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as ac:
        response = await ac.get("/health")
        csrf_token = response.cookies.get("csrf_token")
        if csrf_token:
            ac.headers["X-CSRF-Token"] = csrf_token
        yield ac


@pytest.fixture
def auth_token(api_settings):
    """Create valid JWT token for testing."""
    token = create_access_token(
        data={"sub": "testuser", "role": "signer"},  # Updated for RBAC
        expires_delta=timedelta(minutes=30),
    )
    return token


@pytest.fixture
def admin_token(api_settings):
    """Create valid admin JWT token for testing."""
    token = create_access_token(
        data={"sub": "admin", "role": "admin"},
        expires_delta=timedelta(minutes=30),
    )
    return token


@pytest.fixture
def auth_headers(auth_token):
    """Create authentication headers with JWT token."""
    return {"Authorization": f"Bearer {auth_token}"}


@pytest.fixture
def admin_headers(admin_token):
    """Create authentication headers with admin JWT token."""
    return {"Authorization": f"Bearer {admin_token}"}


@pytest.fixture
def api_key_headers(api_settings):
    """Create authentication headers with API key."""
    return {"X-API-Key": "test-api-key-123"}


@pytest.fixture
def sample_pdf():
    """
    Create minimal valid PDF for testing.

    Returns PDF bytes that can be used with files parameter.
    """
    import fitz

    doc = fitz.open()
    try:
        page = doc.new_page(width=612, height=792)
        page.insert_text((72, 72), "Test PDF")
        return doc.tobytes()
    finally:
        doc.close()


@pytest.fixture
def sample_pdf_file(sample_pdf):
    """Create temporary PDF file for testing."""
    with tempfile.NamedTemporaryFile(suffix=".pdf", delete=False) as f:
        f.write(sample_pdf)
        temp_path = Path(f.name)

    yield temp_path

    # Cleanup
    temp_path.unlink(missing_ok=True)


# --- Health & Auth Tests ---


async def test_health_check(client):
    """Test health check endpoint returns healthy status."""
    # Act
    response = await client.get("/health")

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["status"] == "healthy"
    assert "version" in data


async def test_auth_token_success(client):
    """Test successful authentication with valid credentials."""
    # Arrange
    credentials = {"username": "testuser", "password": "testpass"}

    # Act
    response = await client.post("/auth/token", json=credentials)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"  # noqa: S105
    assert "expires_in" in data


async def test_auth_token_empty_credentials(client):
    """Test authentication fails with empty credentials."""
    # Arrange
    credentials = {"username": "", "password": ""}

    # Act
    response = await client.post("/auth/token", json=credentials)

    # Assert - Pydantic validation fails before auth check
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    assert "detail" in response.json()


async def test_auth_refresh_token(client, auth_headers):
    """Test token refresh with valid token."""
    # Act
    response = await client.post("/auth/refresh", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert "access_token" in data
    assert data["token_type"] == "bearer"  # noqa: S105


async def test_auth_get_user_info(client, auth_headers):
    """Test retrieving current user information."""
    # Act
    response = await client.get("/auth/me", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["username"] == "testuser"
    assert "email" in data
    assert data["role"] == "signer"  # Updated for RBAC: default role is signer
    assert data["disabled"] is False


async def test_protected_endpoint_without_auth(client):
    """Test protected endpoint returns 401 without authentication."""
    # Act
    response = await client.get("/api/v1/certificates/tokens")

    # Assert
    assert response.status_code == status.HTTP_401_UNAUTHORIZED


async def test_protected_endpoint_with_invalid_token(client):
    """Test protected endpoint returns 401 with invalid token."""
    # Arrange
    invalid_headers = {"Authorization": "Bearer invalid-token-123"}

    # Act
    response = await client.get("/api/v1/certificates/tokens", headers=invalid_headers)

    # Assert
    assert response.status_code == status.HTTP_401_UNAUTHORIZED


async def test_api_key_authentication(client, api_key_headers):
    """Test API key authentication works for protected endpoints."""
    # Act - Mock to avoid NSS errors
    with patch("pdfsigner.api.routes.certificates.CertificateService") as mock_service:
        mock_instance = Mock()
        mock_instance.get_available_tokens.return_value = []
        mock_instance.close.return_value = None
        mock_service.return_value = mock_instance

        response = await client.get("/api/v1/certificates/tokens", headers=api_key_headers)

    # Assert
    assert response.status_code in [status.HTTP_200_OK, status.HTTP_503_SERVICE_UNAVAILABLE]


# --- Validate Tests ---


async def test_validate_unsigned_pdf(client, auth_headers, sample_pdf):
    """Test validating unsigned PDF returns correct status."""
    # Arrange
    files = {"file": ("test.pdf", sample_pdf, "application/pdf")}

    # Act
    response = await client.post("/api/v1/validate/", files=files, headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["filename"] == "test.pdf"
    assert data["is_signed"] is False
    assert data["signature_count"] == 0


async def test_validate_missing_file(client, auth_headers):
    """Test validation fails when no file provided."""
    # Act
    response = await client.post("/api/v1/validate/", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


async def test_validate_invalid_file_type(client, auth_headers):
    """Test validation fails with non-PDF file."""
    # Arrange
    files = {"file": ("test.txt", b"Not a PDF", "text/plain")}

    # Act
    response = await client.post("/api/v1/validate/", files=files, headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_400_BAD_REQUEST
    assert "PDF" in response.json()["detail"]


async def test_validate_empty_file(client, auth_headers):
    """Test validation fails with empty file."""
    # Arrange
    files = {"file": ("empty.pdf", b"", "application/pdf")}

    # Act
    response = await client.post("/api/v1/validate/", files=files, headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_400_BAD_REQUEST


async def test_validate_batch_success(client, auth_headers, sample_pdf):
    """Test batch validation with multiple PDFs."""
    # Arrange
    files = [
        ("files", ("test1.pdf", sample_pdf, "application/pdf")),
        ("files", ("test2.pdf", sample_pdf, "application/pdf")),
    ]

    # Act
    response = await client.post("/api/v1/validate/batch", files=files, headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["total"] == 2
    assert len(data["results"]) == 2


async def test_validate_batch_empty(client, auth_headers):
    """Test batch validation fails with no files."""
    # Act
    response = await client.post("/api/v1/validate/batch", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


async def test_validate_batch_too_many_files(client, auth_headers, sample_pdf):
    """Test batch validation fails with too many files."""
    # Arrange - Create 51 files (over the limit of 50)
    files = [("files", (f"test{i}.pdf", sample_pdf, "application/pdf")) for i in range(51)]

    # Act
    response = await client.post("/api/v1/validate/batch", files=files, headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_413_REQUEST_ENTITY_TOO_LARGE


def _make_signed_pdf(tmp_path: Path) -> bytes:
    """Create a real signed PDF with a self-signed certificate (offline)."""
    from datetime import UTC, datetime

    import fitz
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
    from pyhanko.sign import signers
    from pyhanko.sign.fields import SigFieldSpec

    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "API Test Signer")])
    now = datetime.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    key_path = tmp_path / "key.pem"
    cert_path = tmp_path / "cert.pem"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    signer = signers.SimpleSigner.load(
        key_file=str(key_path), cert_file=str(cert_path), key_passphrase=None
    )
    source = tmp_path / "source.pdf"
    doc = fitz.open()
    try:
        doc.new_page(width=300, height=400)
        doc.save(str(source))
    finally:
        doc.close()
    with open(source, "rb") as inf:
        writer = IncrementalPdfFileWriter(inf)
        signed = signers.sign_pdf(
            writer,
            signers.PdfSignatureMetadata(field_name="Signature1"),
            signer=signer,
            new_field_spec=SigFieldSpec(sig_field_name="Signature1"),
        )
        return bytes(signed.getbuffer())


async def test_validate_signed_pdf_real_no_mocks(client, auth_headers, tmp_path):
    """Real validation in the async API must work outside the event loop."""
    import asyncio

    signed_pdf = await asyncio.to_thread(_make_signed_pdf, tmp_path)
    files = {"file": ("signed.pdf", signed_pdf, "application/pdf")}

    response = await client.post("/api/v1/validate/", files=files, headers=auth_headers)

    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["filename"] == "signed.pdf"
    assert data["is_signed"] is True
    assert data["signature_count"] == 1
    assert data["is_valid"] is False
    assert data["all_trusted"] is False
    assert data["document_timestamps"] == []
    assert len(data["signatures"]) == 1
    signature = data["signatures"][0]
    assert signature["status"] == "intact_untrusted"
    assert signature["trusted"] is False
    assert signature["integrity_ok"] is True
    assert signature["is_valid"] is False
    assert signature["trust_anchor"] is None
    assert signature["trust_problem"] is not None
    assert signature["revocation_source"] is None
    assert signature["timestamp_trusted"] is False
    assert signature["validation_time"] is not None


async def test_validate_unsigned_pdf_reports_not_trusted(client, auth_headers, tmp_path):
    import fitz

    source = tmp_path / "unsigned.pdf"
    doc = fitz.open()
    try:
        doc.new_page(width=300, height=400)
        doc.save(str(source))
    finally:
        doc.close()
    files = {"file": ("unsigned.pdf", source.read_bytes(), "application/pdf")}
    response = await client.post("/api/v1/validate/", files=files, headers=auth_headers)
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["is_valid"] is True
    assert data["all_trusted"] is False


async def test_validate_encrypted_pdf_requires_password_422(client, auth_headers, tmp_path):
    import fitz

    source = tmp_path / "encrypted.pdf"
    doc = fitz.open()
    try:
        page = doc.new_page(width=300, height=400)
        page.insert_text((72, 72), "Encrypted API PDF")
        doc.save(
            str(source),
            encryption=fitz.PDF_ENCRYPT_AES_256,
            owner_pw="owner-secret",
            user_pw="pdf-secret",
        )
    finally:
        doc.close()
    files = {"file": ("encrypted.pdf", source.read_bytes(), "application/pdf")}
    response = await client.post("/api/v1/validate/", files=files, headers=auth_headers)
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    detail = response.json()["detail"]
    assert detail["error_code"] == "pdf_password_required"
    assert "password" in detail["message"].lower()
    assert "pdf-secret" not in response.text


# --- Sign Tests ---


async def test_sign_returns_job_id(client, auth_headers, sample_pdf):
    """Test signing endpoint returns job ID for async processing."""
    # Arrange
    files = {"file": ("document.pdf", sample_pdf, "application/pdf")}

    # Act
    response = await client.post("/api/v1/sign/", files=files, headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert "job_id" in data
    assert data["status"] == "pending"
    assert "message" in data


async def test_sign_with_parameters(client, auth_headers, sample_pdf):
    """Test signing with custom parameters."""
    # Arrange
    files = {"file": ("document.pdf", sample_pdf, "application/pdf")}
    params = {
        "reason": "Approval",
        "location": "New York, NY",
        "visible_signature": "true",
        "embed_ltv": "false",
    }

    # Act
    response = await client.post("/api/v1/sign/", files=files, data=params, headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert "job_id" in data


async def test_sign_invalid_file_type(client, auth_headers):
    """Test signing fails with non-PDF file."""
    # Arrange
    files = {"file": ("document.txt", b"Not a PDF", "text/plain")}

    # Act
    response = await client.post("/api/v1/sign/", files=files, headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_400_BAD_REQUEST


async def test_sign_no_filename(client, auth_headers):
    """Test signing fails with no filename."""
    # Arrange
    files = {"file": ("", b"%PDF-1.4", "application/pdf")}

    # Act
    response = await client.post("/api/v1/sign/", files=files, headers=auth_headers)

    # Assert - FastAPI validates file before business logic
    assert response.status_code in [
        status.HTTP_400_BAD_REQUEST,
        status.HTTP_422_UNPROCESSABLE_ENTITY,
    ]


async def test_sign_file_too_large(client, auth_headers, api_settings):
    """Test signing fails with file exceeding size limit."""
    # Arrange - Create file larger than max_upload_size_mb
    large_content = b"x" * (api_settings.max_upload_size_mb * 1024 * 1024 + 1)
    files = {"file": ("large.pdf", large_content, "application/pdf")}

    # Act
    response = await client.post("/api/v1/sign/", files=files, headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_413_REQUEST_ENTITY_TOO_LARGE


async def test_get_sign_status_not_found(client, auth_headers):
    """Test getting status of non-existent job."""
    # Arrange
    fake_job_id = "00000000-0000-0000-0000-000000000000"

    # Act
    response = await client.get(f"/api/v1/sign/{fake_job_id}/status", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_404_NOT_FOUND


async def test_get_sign_status_success(client, auth_headers, sample_pdf):
    """Test getting status of existing job."""
    # Arrange - Create a job first
    files = {"file": ("document.pdf", sample_pdf, "application/pdf")}

    create_response = await client.post("/api/v1/sign/", files=files, headers=auth_headers)
    job_id = create_response.json()["job_id"]

    # Act
    status_response = await client.get(f"/api/v1/sign/{job_id}/status", headers=auth_headers)

    # Assert
    assert status_response.status_code == status.HTTP_200_OK
    data = status_response.json()
    assert data["job_id"] == job_id
    assert "status" in data
    assert "filename" in data


async def test_download_signed_pdf_not_found(client, auth_headers):
    """Test downloading non-existent signed PDF."""
    # Arrange
    fake_job_id = "00000000-0000-0000-0000-000000000000"

    # Act
    response = await client.get(f"/api/v1/sign/{fake_job_id}/download", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_404_NOT_FOUND


async def test_download_signed_pdf_not_completed(client, auth_headers, sample_pdf):
    """Test downloading PDF from incomplete job."""
    # Arrange - Create a job
    files = {"file": ("document.pdf", sample_pdf, "application/pdf")}

    create_response = await client.post("/api/v1/sign/", files=files, headers=auth_headers)
    job_id = create_response.json()["job_id"]

    # Act - Try to download immediately (job is not completed)
    download_response = await client.get(f"/api/v1/sign/{job_id}/download", headers=auth_headers)

    # Assert
    assert download_response.status_code == status.HTTP_400_BAD_REQUEST


async def test_sign_health_check(client):
    """Test signing service health check."""
    # Act
    response = await client.get("/api/v1/sign/health")

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["status"] == "healthy"
    assert data["service"] == "signing"


# --- Certificate Tests ---


async def test_list_tokens_without_nss(client, auth_headers):
    """Test listing tokens returns service unavailable without NSS."""
    # Act - Mock service to return error
    with patch("pdfsigner.api.routes.certificates.CertificateService") as mock_service:
        from pdfsigner.exceptions import NSSConfigError

        mock_instance = Mock()
        mock_instance.get_available_tokens.side_effect = NSSConfigError("NSS not configured")
        mock_service.return_value = mock_instance

        response = await client.get("/api/v1/certificates/tokens", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_503_SERVICE_UNAVAILABLE


async def test_list_tokens_success(client, auth_headers):
    """Test listing tokens returns available tokens."""
    # Act - Mock service
    with patch("pdfsigner.api.routes.certificates.CertificateService") as mock_service:
        mock_instance = Mock()
        mock_instance.get_available_tokens.return_value = ["Token1", "Token2"]
        mock_instance.close.return_value = None
        mock_service.return_value = mock_instance

        response = await client.get("/api/v1/certificates/tokens", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert isinstance(data, list)
    assert len(data) == 2


async def test_list_certificates_empty(client, auth_headers):
    """Test listing certificates returns empty list without token."""
    # Act - Mock service
    with patch("pdfsigner.api.routes.certificates.CertificateService") as mock_service:
        mock_instance = Mock()
        mock_instance.list_certificates.return_value = []
        mock_instance.close.return_value = None
        mock_service.return_value = mock_instance

        response = await client.get("/api/v1/certificates/", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert isinstance(data, list)
    assert len(data) == 0


async def test_list_certificates_with_token_label(client, auth_headers):
    """Test listing certificates with specific token label."""
    # Act - Mock service
    with patch("pdfsigner.api.routes.certificates.CertificateService") as mock_service:
        from datetime import datetime

        from pdfsigner.api.schemas.certificates import CertificateInfo

        mock_instance = Mock()
        mock_instance.list_certificates.return_value = [
            CertificateInfo(
                id="abc123",
                subject="CN=Test User",
                issuer="CN=Test CA",
                serial_number="123456",
                not_before=datetime(2024, 1, 1, tzinfo=UTC),
                not_after=datetime(2025, 1, 1, tzinfo=UTC),
                is_expired=False,
                days_until_expiry=365,
            )
        ]
        mock_instance.close.return_value = None
        mock_service.return_value = mock_instance

        response = await client.get(
            "/api/v1/certificates/",
            params={"token_label": "MyToken", "pin": "1234"},
            headers=auth_headers,
        )

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert isinstance(data, list)


async def test_get_certificate_not_found(client, auth_headers):
    """Test getting non-existent certificate."""
    # Act - Mock service
    with patch("pdfsigner.api.routes.certificates.CertificateService") as mock_service:
        from pdfsigner.exceptions import CertificateNotFoundError

        mock_instance = Mock()
        mock_instance.get_certificate.side_effect = CertificateNotFoundError("Not found")
        mock_instance.close.return_value = None
        mock_service.return_value = mock_instance

        response = await client.get("/api/v1/certificates/invalid-id", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_404_NOT_FOUND


async def test_get_certificate_success(client, auth_headers):
    """Test getting certificate by ID."""
    # Act - Mock service
    with patch("pdfsigner.api.routes.certificates.CertificateService") as mock_service:
        from datetime import datetime

        from pdfsigner.api.schemas.certificates import CertificateInfo

        mock_instance = Mock()
        mock_instance.get_certificate.return_value = CertificateInfo(
            id="abc123",
            subject="CN=Test User",
            issuer="CN=Test CA",
            serial_number="123456",
            not_before=datetime(2024, 1, 1, tzinfo=UTC),
            not_after=datetime(2025, 1, 1, tzinfo=UTC),
            is_expired=False,
            days_until_expiry=365,
        )
        mock_instance.close.return_value = None
        mock_service.return_value = mock_instance

        response = await client.get("/api/v1/certificates/abc123", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK


async def test_get_certificate_chain(client, auth_headers):
    """Test getting certificate chain."""
    # Act - Mock service
    with patch("pdfsigner.api.routes.certificates.CertificateService") as mock_service:
        from datetime import datetime

        from pdfsigner.api.schemas.certificates import CertificateChain, CertificateInfo

        mock_instance = Mock()
        mock_instance.get_certificate_chain.return_value = CertificateChain(
            certificates=[
                CertificateInfo(
                    id="aaa",
                    subject="CN=End Entity",
                    issuer="CN=Intermediate CA",
                    serial_number="111",
                    not_before=datetime(2024, 1, 1, tzinfo=UTC),
                    not_after=datetime(2025, 1, 1, tzinfo=UTC),
                    is_expired=False,
                    days_until_expiry=365,
                ),
                CertificateInfo(
                    id="bbb",
                    subject="CN=Intermediate CA",
                    issuer="CN=Root CA",
                    serial_number="222",
                    not_before=datetime(2023, 1, 1, tzinfo=UTC),
                    not_after=datetime(2026, 1, 1, tzinfo=UTC),
                    is_expired=False,
                    days_until_expiry=730,
                ),
            ],
            is_complete=True,
            validation_errors=[],
        )
        mock_instance.close.return_value = None
        mock_service.return_value = mock_instance

        response = await client.get("/api/v1/certificates/abc123/chain", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert "certificates" in data
    assert len(data["certificates"]) == 2


# --- Error Handling Tests ---


async def test_invalid_json_request(client, auth_headers):
    """Test API handles invalid JSON gracefully."""
    # Act
    response = await client.post(
        "/auth/token",
        content=b"invalid-json",
        headers={"Content-Type": "application/json"},
    )

    # Assert
    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


async def test_method_not_allowed(client):
    """Test API returns 405 for unsupported methods."""
    # Act
    response = await client.put("/health")

    # Assert
    assert response.status_code == status.HTTP_405_METHOD_NOT_ALLOWED


async def test_not_found_route(client):
    """Test API returns 404 for non-existent routes."""
    # Act
    response = await client.get("/api/v1/nonexistent")

    # Assert
    assert response.status_code == status.HTTP_404_NOT_FOUND


# --- Token Expiration Tests ---


async def test_expired_token(client, api_settings):
    """Test API rejects expired tokens."""
    # Arrange - Create expired token
    expired_token = create_access_token(
        data={"sub": "testuser", "role": "user"},
        expires_delta=timedelta(seconds=-1),  # Already expired
    )
    headers = {"Authorization": f"Bearer {expired_token}"}

    # Act
    response = await client.get("/auth/me", headers=headers)

    # Assert
    assert response.status_code == status.HTTP_401_UNAUTHORIZED


async def test_malformed_token(client):
    """Test API rejects malformed JWT tokens."""
    # Arrange
    headers = {"Authorization": "Bearer malformed.token.here"}

    # Act
    response = await client.get("/auth/me", headers=headers)

    # Assert
    assert response.status_code == status.HTTP_401_UNAUTHORIZED


# --- Role-Based Access Tests ---


async def test_admin_role_in_token(client, admin_headers):
    """Test admin role is correctly set in token."""
    # Act
    response = await client.get("/auth/me", headers=admin_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["role"] == "admin"


async def test_user_role_in_token(client, auth_headers):
    """Test user role is correctly set in token."""
    # Act
    response = await client.get("/auth/me", headers=auth_headers)

    # Assert
    assert response.status_code == status.HTTP_200_OK
    data = response.json()
    assert data["role"] == "signer"  # Updated for RBAC: default role is signer


# --- Safe Output Tests ---


async def test_signing_service_generate_output_path_uses_suffix_and_collisions(
    tmp_path: Path, monkeypatch
):
    from types import SimpleNamespace

    from pdfsigner.api.services.signing_service import SigningService

    monkeypatch.setattr(
        "pdfsigner.api.services.signing_service.get_settings",
        lambda: SimpleNamespace(output_suffix="_firmado"),
    )
    service = SigningService()
    source = tmp_path / "doc.pdf"
    source.write_bytes(b"%PDF-1.4")
    (tmp_path / "doc_firmado.pdf").write_bytes(b"existing")

    output = service._generate_output_path(source)

    assert output == tmp_path / "doc_firmado (2).pdf"


async def test_signing_service_background_forces_overwrite_false(tmp_path: Path, monkeypatch):
    from types import SimpleNamespace

    from pdfsigner.api.schemas.sign import SignRequest
    from pdfsigner.api.services.signing_service import SigningService
    from pdfsigner.core.signer.pdf_signer import SigningResult

    monkeypatch.setattr(
        "pdfsigner.api.services.signing_service.get_settings",
        lambda: SimpleNamespace(output_suffix="_signed"),
    )
    service = SigningService()
    input_path = tmp_path / "input.pdf"
    input_path.write_bytes(b"%PDF-1.4")
    job_id = service.create_job("document.pdf", input_path, "testuser")
    captured: dict = {}

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            captured.update(kwargs)
            return SigningResult(
                success=True,
                input_path=kwargs["input_path"],
                output_path=kwargs["output_path"],
            )

    monkeypatch.setattr("pdfsigner.api.services.signing_service.PDFSigner", FakePDFSigner)

    try:
        await service.sign_pdf_background(job_id, SignRequest())
    finally:
        service._jobs.pop(job_id, None)

    assert captured["overwrite"] is False
    assert captured["output_path"] == tmp_path / "document_signed.pdf"
    assert service is not None


async def test_download_signed_pdf_uses_actual_output_filename(
    client, auth_headers, tmp_path: Path
):
    from datetime import UTC, datetime

    from pdfsigner.api.services.signing_service import get_signing_service

    service = get_signing_service()
    input_path = tmp_path / "upload.pdf"
    input_path.write_bytes(b"%PDF-1.4")
    job_id = service.create_job("document.pdf", input_path, "testuser")
    job = service.get_job(job_id)
    assert job is not None
    output = tmp_path / "document_signed (2).pdf"
    output.write_bytes(b"%PDF-1.4 signed")
    job.status = "completed"
    job.output_path = output
    job.completed_at = datetime.now(UTC)

    try:
        response = await client.get(f"/api/v1/sign/{job_id}/download", headers=auth_headers)
    finally:
        service._jobs.pop(job_id, None)

    assert response.status_code == status.HTTP_200_OK
    disposition = unquote(response.headers.get("content-disposition", ""))
    assert "document_signed (2).pdf" in disposition


async def test_output_and_download_name_derived_from_original_filename(
    client, auth_headers, sample_pdf, tmp_path: Path, monkeypatch
):
    import io
    from datetime import UTC, datetime
    from types import SimpleNamespace

    from starlette.datastructures import UploadFile

    from pdfsigner.api.services.signing_service import get_signing_service
    from pdfsigner.api.services.upload_handler import validate_and_save_upload

    monkeypatch.setattr(
        "pdfsigner.api.services.upload_handler.get_api_settings",
        lambda: SimpleNamespace(max_upload_size_mb=50, temp_dir=tmp_path),
    )
    monkeypatch.setattr(
        "pdfsigner.api.services.signing_service.get_settings",
        lambda: SimpleNamespace(output_suffix="_signed"),
    )

    upload = UploadFile(filename="../../Quarterly Report.pdf", file=io.BytesIO(sample_pdf))
    safe_name, temp_path = await validate_and_save_upload(upload, "testuser")
    assert temp_path.name.startswith("upload_testuser_")
    assert "testuser" not in safe_name

    base_output = tmp_path / f"{Path(safe_name).stem}_signed.pdf"
    base_output.write_bytes(b"existing signed output")

    service = get_signing_service()
    job_id = service.create_job(safe_name, temp_path, "testuser")
    job = service.get_job(job_id)
    assert job is not None
    expected_output = tmp_path / f"{Path(safe_name).stem}_signed (2).pdf"
    assert job.output_path == expected_output
    assert "upload_" not in job.output_path.name
    assert "testuser" not in job.output_path.name
    assert temp_path.name not in job.output_path.name

    job.output_path.write_bytes(b"%PDF-1.4 signed")
    job.status = "completed"
    job.completed_at = datetime.now(UTC)
    try:
        response = await client.get(f"/api/v1/sign/{job_id}/download", headers=auth_headers)
    finally:
        service._jobs.pop(job_id, None)
        temp_path.unlink(missing_ok=True)
        job.output_path.unlink(missing_ok=True)
        base_output.unlink(missing_ok=True)

    assert response.status_code == status.HTTP_200_OK
    disposition = unquote(response.headers.get("content-disposition", ""))
    assert expected_output.name in disposition
    assert "upload_" not in disposition
    assert "testuser" not in disposition


async def test_signing_service_background_verifies_output_and_reports_fields(
    tmp_path: Path, monkeypatch
):
    import asyncio
    from types import SimpleNamespace

    from pdfsigner.api.schemas.sign import SignRequest
    from pdfsigner.api.services.signing_service import SigningService
    from pdfsigner.core.signer.pdf_signer import SigningResult

    signed_bytes = await asyncio.to_thread(_make_signed_pdf, tmp_path)
    monkeypatch.setattr(
        "pdfsigner.api.services.signing_service.get_settings",
        lambda: SimpleNamespace(output_suffix="_signed"),
    )
    service = SigningService()
    input_path = tmp_path / "input.pdf"
    input_path.write_bytes(b"%PDF-1.4")
    job_id = service.create_job("document.pdf", input_path, "testuser")

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            output = Path(kwargs["output_path"])
            output.write_bytes(signed_bytes)
            return SigningResult(
                success=True,
                input_path=kwargs["input_path"],
                output_path=output,
                warnings=["No TSA URL configured"],
                field_name="Signature1",
                pades_level=None,
            )

    monkeypatch.setattr("pdfsigner.api.services.signing_service.PDFSigner", FakePDFSigner)
    try:
        await service.sign_pdf_background(job_id, SignRequest())
        job = service.get_job(job_id)
    finally:
        service._jobs.pop(job_id, None)

    assert job is not None
    assert job.status == "completed"
    assert job.verified is True
    assert job.trusted is False
    assert job.pades_level == "B-B"
    assert job.output_path is not None and job.output_path.exists()
    assert job.error_code is None
    assert job.error is None
    assert "No TSA URL configured" in job.warnings
    assert "Signer certificate is not trusted" in job.warnings


async def test_signing_service_failed_verification_marks_job_failed_and_deletes_output(
    tmp_path: Path, monkeypatch, sample_pdf
):
    from types import SimpleNamespace

    from pdfsigner.api.schemas.sign import SignRequest
    from pdfsigner.api.services.signing_service import SigningService
    from pdfsigner.core.signer.pdf_signer import SigningResult

    monkeypatch.setattr(
        "pdfsigner.api.services.signing_service.get_settings",
        lambda: SimpleNamespace(output_suffix="_signed"),
    )
    service = SigningService()
    input_path = tmp_path / "input.pdf"
    input_path.write_bytes(b"%PDF-1.4")
    job_id = service.create_job("document.pdf", input_path, "testuser")
    output_path = tmp_path / "document_signed.pdf"

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            output = Path(kwargs["output_path"])
            output.write_bytes(sample_pdf)
            return SigningResult(
                success=True,
                input_path=kwargs["input_path"],
                output_path=output,
                warnings=["No TSA URL configured"],
            )

    monkeypatch.setattr("pdfsigner.api.services.signing_service.PDFSigner", FakePDFSigner)
    try:
        await service.sign_pdf_background(job_id, SignRequest())
        job = service.get_job(job_id)
    finally:
        service._jobs.pop(job_id, None)

    assert job is not None
    assert job.status == "failed"
    assert job.error_code == "verification_failed"
    assert job.verified is False
    assert job.trusted is None
    assert job.pades_level is None
    assert job.output_path is None
    assert not output_path.exists()
    assert job.error is not None
    assert "Post-sign verification failed" in job.error
    assert "No TSA URL configured" in job.warnings


async def test_sign_status_exposes_warnings_error_code_verified_and_failed_download_blocked(
    client, auth_headers, tmp_path, monkeypatch
):
    from types import SimpleNamespace

    import fitz

    from pdfsigner.api.schemas.sign import SignRequest
    from pdfsigner.api.services.signing_service import get_signing_service
    from pdfsigner.core.signer.pdf_signer import SigningResult

    doc = fitz.open()
    try:
        doc.new_page(width=300, height=400)
        unsigned_pdf = doc.tobytes()
    finally:
        doc.close()

    monkeypatch.setattr(
        "pdfsigner.api.services.signing_service.get_settings",
        lambda: SimpleNamespace(output_suffix="_signed"),
    )
    service = get_signing_service()
    input_path = tmp_path / "upload.pdf"
    input_path.write_bytes(b"%PDF-1.4")
    job_id = service.create_job("document.pdf", input_path, "testuser")
    job = service.get_job(job_id)
    assert job is not None
    output_path = tmp_path / "document_signed.pdf"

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
                warnings=["warning one"],
            )

    monkeypatch.setattr("pdfsigner.api.services.signing_service.PDFSigner", UnsignedPDFSigner)
    try:
        await service.sign_pdf_background(job_id, SignRequest())
        status_response = await client.get(f"/api/v1/sign/{job_id}/status", headers=auth_headers)
        download_response = await client.get(
            f"/api/v1/sign/{job_id}/download", headers=auth_headers
        )
    finally:
        service._jobs.pop(job_id, None)

    assert status_response.status_code == status.HTTP_200_OK
    data = status_response.json()
    assert data["status"] == "failed"
    assert data["error_code"] == "verification_failed"
    assert data["verified"] is False
    assert data["trusted"] is None
    assert data["pades_level"] is None
    assert data["warnings"] == [
        "warning one",
        "No regular signatures found in signed output",
    ]
    assert data["download_url"] is None
    assert download_response.status_code == status.HTTP_400_BAD_REQUEST
    assert not output_path.exists()


async def test_signing_service_reuses_result_verification_without_rerun(
    tmp_path: Path, monkeypatch
):
    from types import SimpleNamespace

    from pdfsigner.api.schemas.sign import SignRequest
    from pdfsigner.api.services.signing_service import SigningService
    from pdfsigner.core.signer.pdf_signer import SigningResult
    from pdfsigner.core.validator.post_sign import SignedOutputVerification
    from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus

    monkeypatch.setattr(
        "pdfsigner.api.services.signing_service.get_settings",
        lambda: SimpleNamespace(output_suffix="_signed"),
    )
    service = SigningService()
    input_path = tmp_path / "input.pdf"
    input_path.write_bytes(b"%PDF-1.4")
    job_id = service.create_job("document.pdf", input_path, "testuser")
    output_path = tmp_path / "document_signed.pdf"

    def fail_if_called(*args, **kwargs):
        raise AssertionError("API must reuse SigningResult.verification")

    monkeypatch.setattr(
        "pdfsigner.api.services.signing_service.verify_signed_output",
        fail_if_called,
    )

    class VerifiedPDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            output = Path(kwargs["output_path"])
            output.write_bytes(b"%PDF-1.4 already verified")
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
                    pades_level=PAdESLevel.B_T,
                    status=SignatureStatus.VALID,
                    reasons=(),
                    error=None,
                ),
                pades_level=PAdESLevel.B_T,
                warnings=[],
            )

    monkeypatch.setattr("pdfsigner.api.services.signing_service.PDFSigner", VerifiedPDFSigner)
    try:
        await service.sign_pdf_background(job_id, SignRequest())
        job = service.get_job(job_id)
    finally:
        service._jobs.pop(job_id, None)

    assert job is not None
    assert job.status == "completed"
    assert job.verified is True
    assert job.trusted is True
    assert job.pades_level == "B-T"
    assert job.warnings == []
    assert job.output_path == output_path and output_path.exists()


# --- Auto field resolution tests ---


def _field_pdf_bytes(tmp_path: Path, name: str, fields: list[dict]) -> bytes:
    from tests.fixtures.form_pdf import create_pdf_with_fields

    path = create_pdf_with_fields(tmp_path / name, fields)
    return path.read_bytes()


async def test_sign_auto_field_unambiguous_resolves_before_job_creation(
    client, auth_headers, tmp_path, monkeypatch
):
    from pdfsigner.api.services.signing_service import SigningService, get_signing_service

    pdf_bytes = _field_pdf_bytes(
        tmp_path,
        "auto_single.pdf",
        [{"name": "SigAuto", "page": 0, "rect": (50, 50, 200, 100)}],
    )
    captured: dict[str, object] = {}

    async def fake_background(self, job_id, request, *, uploaded_p12_path=None):
        captured["job_id"] = job_id
        captured["field_name"] = request.field_name

    monkeypatch.setattr(SigningService, "sign_pdf_background", fake_background)
    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("auto_single.pdf", pdf_bytes, "application/pdf")},
        data={"field_name": "auto"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK
    assert response.json()["status"] == "pending"
    assert captured["field_name"] == "SigAuto"
    service = get_signing_service()
    job_id = response.json()["job_id"]
    try:
        assert service.get_job(job_id) is not None
    finally:
        service.cleanup_job_files(job_id)
        service._jobs.pop(job_id, None)


async def test_sign_auto_field_multiple_usable_returns_422_with_names_and_reasons(
    client, auth_headers, tmp_path
):
    from pdfsigner.api.services.signing_service import get_signing_service

    pdf_bytes = _field_pdf_bytes(
        tmp_path,
        "auto_ambiguous.pdf",
        [
            {"name": "S1", "page": 0, "rect": (50, 50, 200, 100)},
            {"name": "S2", "page": 0, "rect": (50, 200, 200, 250)},
        ],
    )
    service = get_signing_service()
    jobs_before = set(service._jobs)

    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("auto_ambiguous.pdf", pdf_bytes, "application/pdf")},
        data={"field_name": "auto"},
        headers=auth_headers,
    )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    detail = response.json()["detail"]
    assert detail["error_code"] == "ambiguous_field"
    assert detail["available_fields"] == ["S1", "S2"]
    assert detail["reasons"]
    assert any("S1" in reason and "S2" in reason for reason in detail["reasons"])
    assert set(service._jobs) == jobs_before


async def test_sign_auto_field_no_fields_returns_422_before_job_creation(
    client, auth_headers, tmp_path
):
    import fitz

    from pdfsigner.api.services.signing_service import get_signing_service

    doc = fitz.open()
    try:
        doc.new_page(width=300, height=400)
        pdf_bytes = doc.tobytes()
    finally:
        doc.close()
    service = get_signing_service()
    jobs_before = set(service._jobs)

    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("auto_empty.pdf", pdf_bytes, "application/pdf")},
        data={"field_name": "auto"},
        headers=auth_headers,
    )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    detail = response.json()["detail"]
    assert detail["error_code"] == "no_usable_field"
    assert detail["available_fields"] == []
    assert detail["reasons"]
    assert set(service._jobs) == jobs_before


async def test_sign_auto_field_blocked_returns_422_with_reasons(client, auth_headers, tmp_path):
    from pdfsigner.api.services.signing_service import get_signing_service

    pdf_bytes = _field_pdf_bytes(
        tmp_path,
        "auto_blocked.pdf",
        [{"name": "AlreadyUsed", "page": 0, "rect": (50, 50, 200, 100), "signed": True}],
    )
    service = get_signing_service()
    jobs_before = set(service._jobs)

    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("auto_blocked.pdf", pdf_bytes, "application/pdf")},
        data={"field_name": "auto"},
        headers=auth_headers,
    )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    detail = response.json()["detail"]
    assert detail["error_code"] == "blocked_field"
    assert detail["available_fields"] == []
    assert detail["reasons"]
    assert "AlreadyUsed" in " ".join(detail["reasons"])
    assert set(service._jobs) == jobs_before


async def test_sign_explicit_field_keeps_existing_behavior_with_multiple_fields(
    client, auth_headers, tmp_path, monkeypatch
):
    from pdfsigner.api.services.signing_service import SigningService, get_signing_service

    pdf_bytes = _field_pdf_bytes(
        tmp_path,
        "explicit.pdf",
        [
            {"name": "S1", "page": 0, "rect": (50, 50, 200, 100)},
            {"name": "S2", "page": 0, "rect": (50, 200, 200, 250)},
        ],
    )
    captured: dict[str, object] = {}

    async def fake_background(self, job_id, request, *, uploaded_p12_path=None):
        captured["field_name"] = request.field_name

    monkeypatch.setattr(SigningService, "sign_pdf_background", fake_background)
    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("explicit.pdf", pdf_bytes, "application/pdf")},
        data={"field_name": "S2"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK
    assert captured["field_name"] == "S2"
    service = get_signing_service()
    job_id = response.json()["job_id"]
    try:
        assert service.get_job(job_id) is not None
    finally:
        service.cleanup_job_files(job_id)
        service._jobs.pop(job_id, None)


async def test_sign_auto_field_encrypted_with_password_resolves(
    client, auth_headers, tmp_path, monkeypatch
):
    from pdfsigner.api.services.signing_service import SigningService, get_signing_service
    from tests.fixtures.form_pdf import create_pdf_with_fields

    path = create_pdf_with_fields(
        tmp_path / "auto_encrypted.pdf",
        [{"name": "EncSig", "page": 0, "rect": (50, 50, 200, 100)}],
        user_password="pdf-secret",  # noqa: S106
        owner_password="owner-secret",  # noqa: S106
    )
    captured: dict[str, object] = {}

    async def fake_background(self, job_id, request, *, uploaded_p12_path=None):
        captured["field_name"] = request.field_name

    monkeypatch.setattr(SigningService, "sign_pdf_background", fake_background)
    response = await client.post(
        "/api/v1/sign/",
        files={"file": ("auto_encrypted.pdf", path.read_bytes(), "application/pdf")},
        data={"field_name": "auto", "pdf_password": "pdf-secret"},
        headers=auth_headers,
    )
    assert response.status_code == status.HTTP_200_OK
    assert captured["field_name"] == "EncSig"
    assert "pdf-secret" not in response.text
    service = get_signing_service()
    job_id = response.json()["job_id"]
    try:
        assert service.get_job(job_id) is not None
    finally:
        service.cleanup_job_files(job_id)
        service._jobs.pop(job_id, None)
