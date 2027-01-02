"""API tests for password-protected PDF validation."""

from __future__ import annotations

import io
import json

import pytest
from fastapi.exceptions import RequestValidationError
from loguru import logger
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.writer import PdfFileWriter

from pdfsigner.api.main import validation_exception_handler

pytestmark = pytest.mark.anyio

USER_PASSWORD = "pdf-secret"  # noqa: S105
OWNER_PASSWORD = "owner-secret"  # noqa: S105
WRONG_PASSWORD = "wrong-pdf-password"  # noqa: S105


def _page() -> generic.DictionaryObject:
    return generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): generic.ArrayObject(
                [generic.NumberObject(value) for value in (0, 0, 612, 792)]
            ),
            pdf_name("/Resources"): generic.DictionaryObject(),
        }
    )


def _encrypted_pdf_bytes(
    user_password: str = USER_PASSWORD,
    owner_password: str = OWNER_PASSWORD,
) -> bytes:
    writer = PdfFileWriter()
    writer.insert_page(_page())
    writer.encrypt(owner_password, user_password)
    buffer = io.BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


def _plain_pdf_bytes() -> bytes:
    writer = PdfFileWriter()
    writer.insert_page(_page())
    buffer = io.BytesIO()
    writer.write(buffer)
    return buffer.getvalue()


def _unsupported_encrypted_pdf_bytes() -> bytes:
    data = _encrypted_pdf_bytes()
    tampered = data.replace(b"/Filter /Standard", b"/Filter /VendorXX")
    assert tampered != data
    return tampered


def _error_code(response) -> str | None:
    data = response.json()
    detail = data.get("detail")
    if isinstance(detail, dict):
        return detail.get("error_code")
    return data.get("error_code")


async def test_validate_encrypted_single_missing_password_returns_422_code(client, auth_headers):
    files = {"file": ("locked.pdf", _encrypted_pdf_bytes(), "application/pdf")}

    response = await client.post("/api/v1/validate/", files=files, headers=auth_headers)

    assert response.status_code == 422
    assert _error_code(response) == "pdf_password_required"
    assert "password" in response.text.lower()
    assert USER_PASSWORD not in response.text


async def test_validate_encrypted_single_wrong_password_returns_422_code(client, auth_headers):
    files = {"file": ("locked.pdf", _encrypted_pdf_bytes(), "application/pdf")}

    response = await client.post(
        "/api/v1/validate/",
        files=files,
        data={"password": WRONG_PASSWORD},
        headers=auth_headers,
    )

    assert response.status_code == 422
    assert _error_code(response) == "pdf_password_invalid"
    assert WRONG_PASSWORD not in response.text


async def test_validate_encrypted_single_correct_password_reports_encrypted(client, auth_headers):
    files = {"file": ("locked.pdf", _encrypted_pdf_bytes(), "application/pdf")}

    response = await client.post(
        "/api/v1/validate/",
        files=files,
        data={"password": USER_PASSWORD},
        headers=auth_headers,
    )

    assert response.status_code == 200
    data = response.json()
    assert data["encrypted"] is True
    assert data["error_code"] is None
    assert data["errors"] == []
    assert data["is_valid"] is True
    assert USER_PASSWORD not in response.text


async def test_validate_encrypted_single_owner_password_succeeds(client, auth_headers):
    files = {"file": ("locked.pdf", _encrypted_pdf_bytes(), "application/pdf")}

    response = await client.post(
        "/api/v1/validate/",
        files=files,
        data={"password": OWNER_PASSWORD},
        headers=auth_headers,
    )

    assert response.status_code == 200
    data = response.json()
    assert data["encrypted"] is True
    assert data["error_code"] is None


async def test_validate_blank_password_is_treated_as_absent(client, auth_headers):
    files = {"file": ("locked.pdf", _encrypted_pdf_bytes(), "application/pdf")}

    response = await client.post(
        "/api/v1/validate/",
        files=files,
        data={"password": ""},
        headers=auth_headers,
    )

    assert response.status_code == 422
    assert _error_code(response) == "pdf_password_required"


async def test_validate_empty_user_password_succeeds_without_password(client, auth_headers):
    files = {
        "file": (
            "empty-user.pdf",
            _encrypted_pdf_bytes(user_password="", owner_password=OWNER_PASSWORD),
            "application/pdf",
        )
    }

    response = await client.post("/api/v1/validate/", files=files, headers=auth_headers)

    assert response.status_code == 200
    data = response.json()
    assert data["encrypted"] is True
    assert data["is_valid"] is True
    assert data["error_code"] is None


async def test_validate_unsupported_encryption_returns_422_code(client, auth_headers):
    files = {
        "file": (
            "unsupported.pdf",
            _unsupported_encrypted_pdf_bytes(),
            "application/pdf",
        )
    }

    response = await client.post(
        "/api/v1/validate/",
        files=files,
        data={"password": USER_PASSWORD},
        headers=auth_headers,
    )

    assert response.status_code == 422
    assert _error_code(response) == "pdf_encryption_unsupported"
    assert USER_PASSWORD not in response.text


async def test_validate_encrypted_requires_authentication(client):
    files = {"file": ("locked.pdf", _encrypted_pdf_bytes(), "application/pdf")}

    response = await client.post(
        "/api/v1/validate/",
        files=files,
        data={"password": USER_PASSWORD},
    )

    assert response.status_code == 401


async def test_validate_password_over_max_length_is_redacted(client, auth_headers):
    secret = "s" * 2000
    files = {"file": ("locked.pdf", _encrypted_pdf_bytes(), "application/pdf")}

    response = await client.post(
        "/api/v1/validate/",
        files=files,
        data={"password": secret},
        headers=auth_headers,
    )

    assert response.status_code == 422
    assert secret not in response.text
    detail = response.json()["detail"]
    assert any("password" in error.get("loc", []) for error in detail)


async def test_validation_error_handler_redacts_password_and_pin_fields():
    error = RequestValidationError(
        [
            {
                "type": "string_too_long",
                "loc": ("body", "password"),
                "msg": "String should have at most 1024 characters",
                "input": "super-secret-password",
            },
            {
                "type": "string_too_long",
                "loc": ("body", "pin"),
                "msg": "String should have at most 64 characters",
                "input": "super-secret-pin",
            },
            {
                "type": "missing",
                "loc": ("body", "file"),
                "msg": "Field required",
                "input": None,
            },
        ]
    )

    response = await validation_exception_handler(None, error)
    body = json.loads(response.body)

    assert response.status_code == 422
    assert "super-secret-password" not in response.body.decode()
    assert "super-secret-pin" not in response.body.decode()
    assert body["detail"][0]["loc"] == ["body", "password"]
    assert body["detail"][0]["input"] == "<redacted>"
    assert body["detail"][1]["input"] == "<redacted>"
    assert body["detail"][2]["loc"] == ["body", "file"]


async def test_validate_batch_returns_200_per_item_password_errors(client, auth_headers):
    locked = _encrypted_pdf_bytes()
    files = [
        ("files", ("plain.pdf", _plain_pdf_bytes(), "application/pdf")),
        ("files", ("locked.pdf", locked, "application/pdf")),
    ]

    response = await client.post(
        "/api/v1/validate/batch",
        files=files,
        headers=auth_headers,
    )

    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 2
    assert data["invalid"] == 1
    plain_result, locked_result = data["results"]
    assert plain_result["encrypted"] is False
    assert plain_result["error_code"] is None
    assert locked_result["encrypted"] is True
    assert locked_result["error_code"] == "password_required"
    assert locked_result["is_valid"] is False
    assert any("password" in error.lower() for error in locked_result["errors"])

    wrong_response = await client.post(
        "/api/v1/validate/batch",
        files=files,
        data={"password": WRONG_PASSWORD},
        headers=auth_headers,
    )
    assert wrong_response.status_code == 200
    wrong_locked = wrong_response.json()["results"][1]
    assert wrong_locked["encrypted"] is True
    assert wrong_locked["error_code"] == "password_incorrect"
    assert WRONG_PASSWORD not in wrong_response.text

    ok_response = await client.post(
        "/api/v1/validate/batch",
        files=files,
        data={"password": USER_PASSWORD},
        headers=auth_headers,
    )
    assert ok_response.status_code == 200
    ok_locked = ok_response.json()["results"][1]
    assert ok_locked["encrypted"] is True
    assert ok_locked["error_code"] is None
    assert ok_locked["is_valid"] is True


async def test_validate_eidas_encrypted_password_flow(client, auth_headers):
    files = {"file": ("locked.pdf", _encrypted_pdf_bytes(), "application/pdf")}

    missing = await client.post("/api/v1/validate/eidas", files=files, headers=auth_headers)
    assert missing.status_code == 422
    assert _error_code(missing) == "pdf_password_required"

    wrong = await client.post(
        "/api/v1/validate/eidas",
        files=files,
        data={"password": WRONG_PASSWORD},
        headers=auth_headers,
    )
    assert wrong.status_code == 422
    assert _error_code(wrong) == "pdf_password_invalid"
    assert WRONG_PASSWORD not in wrong.text

    ok = await client.post(
        "/api/v1/validate/eidas",
        files=files,
        data={"password": USER_PASSWORD},
        headers=auth_headers,
    )
    assert ok.status_code == 200
    report = ok.json()
    assert report["document"]["encrypted"] is True
    assert report["document"]["error_code"] is None
    assert USER_PASSWORD not in ok.text

    unsupported_files = {
        "file": (
            "unsupported.pdf",
            _unsupported_encrypted_pdf_bytes(),
            "application/pdf",
        )
    }
    unsupported = await client.post(
        "/api/v1/validate/eidas",
        files=unsupported_files,
        data={"password": USER_PASSWORD},
        headers=auth_headers,
    )
    assert unsupported.status_code == 422
    assert _error_code(unsupported) == "pdf_encryption_unsupported"


async def test_validate_never_logs_password(client, auth_headers):
    captured: list[str] = []
    sink_id = logger.add(lambda message: captured.append(str(message)), level="TRACE")
    try:
        files = {"file": ("locked.pdf", _encrypted_pdf_bytes(), "application/pdf")}
        wrong = await client.post(
            "/api/v1/validate/",
            files=files,
            data={"password": WRONG_PASSWORD},
            headers=auth_headers,
        )
        ok = await client.post(
            "/api/v1/validate/",
            files=files,
            data={"password": USER_PASSWORD},
            headers=auth_headers,
        )
    finally:
        logger.remove(sink_id)

    logs = "".join(captured)
    assert wrong.status_code == 422
    assert ok.status_code == 200
    assert WRONG_PASSWORD not in logs
    assert USER_PASSWORD not in logs
    assert WRONG_PASSWORD not in wrong.text
    assert USER_PASSWORD not in ok.text
