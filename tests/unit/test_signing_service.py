"""Unit tests for the API signing service worker and credential handling."""

from __future__ import annotations

import asyncio
import socket
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from loguru import logger
from pydantic import SecretStr
from pyhanko.sign.timestamps import TimestampRequestError

from pdfsigner.api.schemas.sign import SignRequest
from pdfsigner.api.services import signing_service as signing_service_module
from pdfsigner.api.services.signing_service import SigningService
from pdfsigner.core.signer import lta_handler as lta_handler_module
from pdfsigner.core.signer.lta_handler import LTAHandler, TSAConfig, validate_tsa_url
from pdfsigner.core.signer.pdf_signer import SigningResult
from pdfsigner.core.validator.post_sign import SignedOutputVerification
from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus
from pdfsigner.exceptions import CertificatePasswordError, TSAConnectionError


def _api_settings(tmp_path: Path, **overrides):
    p12 = tmp_path / "signer.p12"
    p12.write_bytes(b"dummy")
    p12.chmod(0o600)
    values = {
        "signing_backend": "pkcs12",
        "pkcs12_path": p12,
        "pkcs12_password": SecretStr("p12-secret-value"),
        "pkcs11_pin": None,
        "pkcs11_pin_file": None,
        "pkcs11_token_label": None,
        "pkcs11_cert_label": None,
        "pkcs11_cert_id_hex": None,
        "signing_max_concurrency": 1,
        "allow_request_pin": False,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _app_settings(tmp_path: Path, **overrides):
    values = {
        "output_suffix": "_signed",
        "output_overwrite": False,
        "ltv_enabled": False,
        "ltv_fail_open": True,
        "auto_verify_after_signing": True,
        "default_visible": False,
        "default_page": "last",
        "signature_width_mm": 50,
        "signature_height_mm": 20,
        "signature_image_path": None,
        "qr_enabled": False,
        "qr_position": "left",
        "signature_template": "",
        "tsa_url": "",
        "tsa_username": None,
        "tsa_password": None,
        "archive_ts_enabled": False,
        "archive_ts_auto": False,
        "archive_ts_tsa_urls": [],
        "nss_db_path": tmp_path / "nss",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _configure(monkeypatch, api_settings, app_settings):
    monkeypatch.setattr(signing_service_module, "get_api_settings", lambda: api_settings)
    monkeypatch.setattr(signing_service_module, "get_settings", lambda: app_settings)


def _make_job(service: SigningService, tmp_path: Path, name: str = "input.pdf"):
    input_path = tmp_path / name
    input_path.write_bytes(b"%PDF-1.4\n")
    job_id = service.create_job("document.pdf", input_path, "testuser")
    job = service.get_job(job_id)
    assert job is not None
    return job_id, job


def _verified_result(kwargs, *, level=PAdESLevel.B_B, warnings=None, field_name="Signature1"):
    output = Path(kwargs["output_path"])
    output.write_bytes(b"%PDF-1.4\nsigned")
    return SigningResult(
        success=True,
        input_path=kwargs["input_path"],
        output_path=output,
        warnings=list(warnings or []),
        field_name=field_name,
        verification=SignedOutputVerification(
            checked=True,
            signature_field=field_name,
            valid=True,
            trusted=False,
            pades_level=level,
            status=SignatureStatus.INTACT_UNTRUSTED,
            reasons=(),
            error=None,
        ),
        pades_level=level,
    )


def test_pkcs12_worker_forwards_request_options_and_builds_signer(tmp_path, monkeypatch):
    api_settings = _api_settings(tmp_path)
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    captured: dict = {}
    signer_credentials: dict = {}

    def fake_create_pkcs12_signer(path, password):
        signer_credentials["path"] = path
        signer_credentials["password"] = password
        return object()

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            captured["init"] = kwargs

        def sign_pdf(self, **kwargs):
            captured["sign"] = kwargs
            return _verified_result(kwargs)

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", fake_create_pkcs12_signer)
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)

    request = SignRequest(
        reason="Approval",
        location="Buenos Aires",
        contact_info="signer@example.test",
        visible_signature=True,
        signature_page="first",
        field_name="Signature1",
        width_mm=61.5,
        height_mm=24.5,
        tsa_url="https://8.8.8.8/tsr",
        embed_ltv=True,
        add_archive_ts=True,
        pdf_password=SecretStr("pdf-secret-value"),
    )
    asyncio.run(service.sign_pdf_background(job_id, request))

    assert signer_credentials["path"] == api_settings.pkcs12_path
    assert signer_credentials["password"] == "p12-secret-value"  # noqa: S105
    assert "signer" in captured["init"]
    assert "nss_handler" not in captured["init"]
    lta_handler = captured["init"]["lta_handler"]
    assert isinstance(lta_handler, LTAHandler)
    assert lta_handler.tsa_config.url == "https://8.8.8.8/tsr"
    assert lta_handler.tsa_config.username is None
    assert lta_handler.tsa_config.password is None

    sign_kwargs = captured["sign"]
    assert sign_kwargs["reason"] == "Approval"
    assert sign_kwargs["location"] == "Buenos Aires"
    assert sign_kwargs["contact_info"] == "signer@example.test"
    assert sign_kwargs["field_name"] == "Signature1"
    assert sign_kwargs["password"] == "pdf-secret-value"  # noqa: S105
    assert sign_kwargs["embed_ltv"] is True
    assert sign_kwargs["add_archive_ts"] is True
    assert sign_kwargs["archive_ts_tsa_urls"] is None
    assert sign_kwargs["overwrite"] is False
    assert sign_kwargs["cert_id"] is None
    appearance = sign_kwargs["appearance"]
    assert appearance.visible is True
    assert appearance.page == "first"
    assert appearance.width_mm == 61.5
    assert appearance.height_mm == 24.5

    assert job.status == "completed"
    assert job.verified is True
    assert job.pades_level == "B-B"
    assert job.error_code is None
    assert job.output_path is not None and job.output_path.exists()
    assert request.pdf_password is None


def test_worker_forwards_template_position_qr_field_and_implies_visible_for_qr(
    tmp_path, monkeypatch
):
    from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference

    api_settings = _api_settings(tmp_path)
    app_settings = _app_settings(
        tmp_path,
        signature_template="corporate",
        signature_position="bottom_right",
        default_visible=False,
        signature_width_mm=50,
        signature_height_mm=20,
        qr_enabled=False,
    )
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    captured: dict = {}

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            captured["sign"] = kwargs
            return _verified_result(kwargs)

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)

    request = SignRequest(
        visible_signature=None,
        signature_page="all",
        signature_template="minimal",
        signature_position="top_left",
        qr_code=True,
        field_name="Sig1",
        embed_ltv=False,
    )
    asyncio.run(service.sign_pdf_background(job_id, request))

    assert job.status == "completed"
    assert captured["sign"]["field_name"] == "Sig1"
    appearance = captured["sign"]["appearance"]
    assert appearance.visible is True
    assert appearance.template == "minimal"
    assert appearance.width_mm == 60
    assert appearance.height_mm == 12
    assert appearance.page == "all"
    assert appearance.position_preference is PositionPreference.TOP_LEFT
    assert appearance.qr_enabled is True


def test_worker_empty_template_disables_configured_template_and_uses_settings_position(
    tmp_path, monkeypatch
):
    from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference

    api_settings = _api_settings(tmp_path)
    app_settings = _app_settings(
        tmp_path,
        signature_template="corporate",
        signature_position="bottom_right",
        default_visible=True,
        signature_width_mm=55,
        signature_height_mm=23,
        qr_enabled=True,
    )
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    captured: dict = {}

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            captured["sign"] = kwargs
            return _verified_result(kwargs)

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)

    request = SignRequest(
        visible_signature=True,
        signature_template="",
        signature_page="first",
        embed_ltv=False,
    )
    asyncio.run(service.sign_pdf_background(job_id, request))

    assert job.status == "completed"
    appearance = captured["sign"]["appearance"]
    assert appearance.template == ""
    assert appearance.width_mm == 55
    assert appearance.height_mm == 23
    assert appearance.visible is True
    assert appearance.page == "first"
    assert appearance.position_preference is PositionPreference.BOTTOM_RIGHT
    assert appearance.qr_enabled is True


def test_worker_validates_template_existence_before_building_credentials(tmp_path, monkeypatch):
    api_settings = _api_settings(tmp_path)
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    calls: list[str] = []

    def fake_p12(path, password):
        calls.append("p12")
        return object()

    class ForbiddenPDFSigner:
        def __init__(self, *args, **kwargs):
            calls.append("signer")

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", fake_p12)
    monkeypatch.setattr(signing_service_module, "PDFSigner", ForbiddenPDFSigner)

    asyncio.run(
        service.sign_pdf_background(
            job_id,
            SignRequest(signature_template="missing_template_xyz", embed_ltv=False),
        )
    )

    assert job.status == "failed"
    assert job.error_code == "invalid_template"
    assert "template" in (job.error or "").lower()
    assert job.verified is None
    assert calls == []


def test_worker_tsa_override_withholds_configured_credentials(tmp_path, monkeypatch):
    api_settings = _api_settings(tmp_path)
    app_settings = _app_settings(
        tmp_path,
        tsa_url="https://8.8.8.8/configured",
        tsa_username="tsa-user",
        tsa_password=SecretStr("tsa-secret-value"),
    )
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    captured: dict = {}

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            captured["init"] = kwargs

        def sign_pdf(self, **kwargs):
            return _verified_result(kwargs)

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)

    asyncio.run(
        service.sign_pdf_background(
            job_id,
            SignRequest(tsa_url="https://1.1.1.1/override", embed_ltv=False),
        )
    )

    assert job.status == "completed"
    handler = captured["init"]["lta_handler"]
    assert handler.tsa_config.url == "https://1.1.1.1/override"
    assert handler.tsa_config.username is None
    assert handler.tsa_config.password is None
    assert "tsa-secret-value" not in repr(job.__dict__)


def test_tsa_override_same_url_attaches_credentials_but_different_url_does_not(
    tmp_path, monkeypatch
):
    app_settings = _app_settings(
        tmp_path,
        tsa_url="https://8.8.8.8/tsr",
        tsa_username="tsa-user",
        tsa_password=SecretStr("tsa-secret"),
    )

    def forbidden_head(*args, **kwargs):
        raise AssertionError("LTAHandler construction must not perform network preflight")

    monkeypatch.setattr("requests.head", forbidden_head)
    monkeypatch.setattr("requests.post", forbidden_head)

    same = LTAHandler.from_settings(
        app_settings,
        validate_connection=False,
        tsa_url_override="https://8.8.8.8/tsr",
    )
    assert same.tsa_config.url == "https://8.8.8.8/tsr"
    assert same.tsa_config.username == "tsa-user"
    assert same.tsa_config.password == "tsa-secret"  # noqa: S105

    different = LTAHandler.from_settings(
        app_settings,
        validate_connection=False,
        tsa_url_override="https://1.1.1.1/tsr",
    )
    assert different.tsa_config.url == "https://1.1.1.1/tsr"
    assert different.tsa_config.username is None
    assert different.tsa_config.password is None

    configured = LTAHandler.from_settings(app_settings, validate_connection=False)
    assert configured.tsa_config.url == "https://8.8.8.8/tsr"
    assert configured.tsa_config.password == "tsa-secret"  # noqa: S105


@pytest.mark.parametrize(
    "url",
    [
        "ftp://tsa.example.test/tsr",
        "file:///etc/passwd",
        "https://user:pass@tsa.example.test/tsr",
        "http://127.0.0.1/tsr",
        "http://localhost/tsr",
        "http://10.0.0.5/tsr",
        "http://192.168.1.10/tsr",
        "http://169.254.169.254/latest/meta-data",
        "http://[::1]/tsr",
        "https://",
        "not-a-url",
    ],
)
def test_validate_tsa_url_rejects_unsafe_values(url):
    with pytest.raises(ValueError):
        validate_tsa_url(url)


def test_validate_tsa_url_accepts_public_http_urls(monkeypatch):
    def fake_getaddrinfo(host, port, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", port))]

    monkeypatch.setattr(lta_handler_module.socket, "getaddrinfo", fake_getaddrinfo)
    assert validate_tsa_url("https://tsa.example.test/tsr") == "https://tsa.example.test/tsr"
    assert (
        validate_tsa_url(" http://tsa.example.com:8080/tsr ") == "http://tsa.example.com:8080/tsr"
    )
    assert validate_tsa_url("https://8.8.8.8/tsr") == "https://8.8.8.8/tsr"


def test_validate_tsa_url_rejects_dns_to_localhost_and_private(monkeypatch):
    for address in ("127.0.0.1", "10.1.2.3", "169.254.169.254", "::1"):

        def fake_getaddrinfo(host, port, *args, _address=address, **kwargs):
            family = socket.AF_INET6 if ":" in _address else socket.AF_INET
            return [(family, socket.SOCK_STREAM, 6, "", (_address, port))]

        monkeypatch.setattr(lta_handler_module.socket, "getaddrinfo", fake_getaddrinfo)
        with pytest.raises(ValueError):
            validate_tsa_url("https://dns-to-local.example.test/tsr")


def test_validate_tsa_url_rejects_mixed_addresses_and_unresolved(monkeypatch):
    infos = [
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.1.2", 443)),
    ]
    monkeypatch.setattr(lta_handler_module.socket, "getaddrinfo", lambda *a, **k: infos)
    with pytest.raises(ValueError):
        validate_tsa_url("https://mixed.example.test/tsr")

    def failing_getaddrinfo(*args, **kwargs):
        raise socket.gaierror("no such host")

    monkeypatch.setattr(lta_handler_module.socket, "getaddrinfo", failing_getaddrinfo)
    with pytest.raises(ValueError):
        validate_tsa_url("https://unresolved.example.test/tsr")


def test_validate_tsa_url_rejects_decimal_and_octal_localhost_encodings(monkeypatch):
    monkeypatch.setattr(
        lta_handler_module.socket,
        "getaddrinfo",
        lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 80))],
    )
    for url in ("http://2130706433/tsr", "http://0177.0.0.1/tsr", "http://0x7f000001/tsr"):
        with pytest.raises(ValueError):
            validate_tsa_url(url)


def test_safe_timestamper_refuses_redirects_and_disables_following(monkeypatch):
    handler = LTAHandler(TSAConfig(url="https://8.8.8.8/tsr"))
    timestamper = handler.get_timestamper()
    captured: dict = {}

    def fake_post(url, payload, **kwargs):
        captured["url"] = url
        captured["kwargs"] = kwargs
        return SimpleNamespace(
            status_code=302,
            headers={"Content-Type": "text/html", "Location": "http://127.0.0.1/"},
            content=b"",
        )

    monkeypatch.setattr(lta_handler_module.requests, "post", fake_post)
    request = SimpleNamespace(dump=lambda: b"request")
    with pytest.raises(TimestampRequestError):
        asyncio.run(timestamper.async_request_tsa_response(request))
    assert captured["kwargs"]["allow_redirects"] is False


def test_validate_tsa_connection_does_not_follow_redirects(monkeypatch):
    handler = LTAHandler(TSAConfig(url="https://8.8.8.8/tsr"))
    captured: dict = {}

    def fake_head(url, **kwargs):
        captured["kwargs"] = kwargs
        return SimpleNamespace(status_code=302, headers={})

    monkeypatch.setattr(lta_handler_module.requests, "head", fake_head)
    with pytest.raises(TSAConnectionError):
        handler.validate_tsa_connection()
    assert captured["kwargs"]["allow_redirects"] is False


def test_pkcs11_worker_initializes_authenticates_selects_cert_and_closes(tmp_path, monkeypatch):
    pin_file = tmp_path / "pin.txt"
    pin_file.write_text("pin-from-file\n", encoding="utf-8")
    pin_file.chmod(0o600)
    api_settings = _api_settings(
        tmp_path,
        signing_backend="pkcs11",
        pkcs12_path=None,
        pkcs12_password=None,
        pkcs11_pin=None,
        pkcs11_pin_file=pin_file,
        pkcs11_token_label="TokenLabel",  # noqa: S106
        pkcs11_cert_label="Signer Cert",
    )
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    handler = SimpleNamespace(
        initialize=lambda: calls.append("initialize"),
        connect_token=lambda label=None: calls.append(("connect", label)),
        authenticate=lambda pin: calls.append(("auth", pin)),
        list_certificates=lambda: [
            SimpleNamespace(label="Other", can_sign=True, pkcs11_id=b"\x00"),
            SimpleNamespace(label="Signer Cert", can_sign=True, pkcs11_id=b"\x0a\x0b"),
        ],
        close=lambda: calls.append("close"),
    )
    calls: list = []
    captured: dict = {}

    def fake_nss_handler(*args, **kwargs):
        captured["nss_init_kwargs"] = kwargs
        calls.append("create")
        return handler

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            captured["signer_init"] = kwargs

        def sign_pdf(self, **kwargs):
            captured["sign"] = kwargs
            return _verified_result(kwargs)

    monkeypatch.setattr(signing_service_module, "NSSHandler", fake_nss_handler)
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)

    asyncio.run(service.sign_pdf_background(job_id, SignRequest(embed_ltv=False)))

    assert calls[0] == "create"
    assert calls[1] == "initialize"
    assert calls[2] == ("connect", "TokenLabel")
    assert calls[3] == ("auth", "pin-from-file")
    assert calls[4] == "close"
    assert captured["nss_init_kwargs"] == {"nss_db_path": app_settings.nss_db_path}
    assert captured["sign"]["cert_id"] == b"\x0a\x0b"
    assert captured["signer_init"]["nss_handler"] is handler
    assert job.status == "completed"


def test_pkcs11_request_pin_is_used_only_when_allow_request_pin_enabled(tmp_path, monkeypatch):
    api_settings = _api_settings(
        tmp_path,
        signing_backend="pkcs11",
        pkcs12_path=None,
        pkcs12_password=None,
        pkcs11_pin=SecretStr("server-pin"),
        pkcs11_token_label=None,
        pkcs11_cert_id_hex="0a0b",
        allow_request_pin=True,
    )
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    auth_values: list[str] = []
    handler = SimpleNamespace(
        initialize=lambda: None,
        connect_token=lambda label=None: None,
        authenticate=lambda pin: auth_values.append(pin),
        list_certificates=lambda: [],
        close=lambda: None,
    )
    monkeypatch.setattr(signing_service_module, "NSSHandler", lambda **kwargs: handler)

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            captured["cert_id"] = kwargs["cert_id"]
            return _verified_result(kwargs)

    captured: dict = {}
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)

    asyncio.run(
        service.sign_pdf_background(
            job_id,
            SignRequest(embed_ltv=False, pin=SecretStr("request-pin")),
        )
    )

    assert auth_values == ["request-pin"]
    assert captured["cert_id"] == b"\x0a\x0b"
    assert job.status == "completed"


def test_pkcs11_worker_closes_token_when_signing_fails(tmp_path, monkeypatch):
    api_settings = _api_settings(
        tmp_path,
        signing_backend="pkcs11",
        pkcs12_path=None,
        pkcs12_password=None,
        pkcs11_pin=SecretStr("server-pin"),
    )
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    closed: list[bool] = []
    handler = SimpleNamespace(
        initialize=lambda: None,
        connect_token=lambda label=None: None,
        authenticate=lambda pin: None,
        list_certificates=lambda: [],
        close=lambda: closed.append(True),
    )
    monkeypatch.setattr(signing_service_module, "NSSHandler", lambda **kwargs: handler)

    class FailingPDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            raise RuntimeError("failure with secret server-pin leaked")

    monkeypatch.setattr(signing_service_module, "PDFSigner", FailingPDFSigner)

    asyncio.run(service.sign_pdf_background(job_id, SignRequest(embed_ltv=False)))

    assert closed == [True]
    assert job.status == "failed"
    assert job.error_code == "signing_failed"
    assert job.error == "Signing failed"
    assert "server-pin" not in (job.error or "")


def test_verification_failure_deletes_output_and_clears_download(tmp_path, monkeypatch):
    api_settings = _api_settings(tmp_path)
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    output_path = tmp_path / "document_signed.pdf"
    monkeypatch.setattr(
        signing_service_module,
        "create_pkcs12_signer",
        lambda path, password: object(),
    )

    # Simulate post-sign verification reporting no signature.
    class FakeVerifier:
        checked = False
        valid = False
        trusted = False
        pades_level = PAdESLevel.UNKNOWN
        reasons = ("No regular signatures found in signed output",)
        error = "no_signature"

    monkeypatch.setattr(
        signing_service_module,
        "verify_signed_output",
        lambda *a, **k: FakeVerifier(),
    )

    class NoVerificationSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            output = Path(kwargs["output_path"])
            output.write_bytes(b"%PDF-1.4 unsigned")
            return SigningResult(
                success=True,
                input_path=kwargs["input_path"],
                output_path=output,
                warnings=["warning one"],
            )

    monkeypatch.setattr(signing_service_module, "PDFSigner", NoVerificationSigner)

    asyncio.run(service.sign_pdf_background(job_id, SignRequest(embed_ltv=False)))

    assert job.status == "failed"
    assert job.error_code == "verification_failed"
    assert job.verified is False
    assert job.pades_level is None
    assert job.output_path is None
    assert not output_path.exists()
    assert "warning one" in job.warnings
    assert "No regular signatures found in signed output" in job.warnings


def test_signing_service_enforces_max_concurrency(tmp_path, monkeypatch):
    api_settings = _api_settings(tmp_path, signing_max_concurrency=1)
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job1, job1_obj = _make_job(service, tmp_path, "one.pdf")
    job2, job2_obj = _make_job(service, tmp_path, "two.pdf")
    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())
    lock = threading.Lock()
    active = 0
    max_active = 0

    class SlowSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            nonlocal active, max_active
            with lock:
                active += 1
                max_active = max(max_active, active)
            time.sleep(0.08)
            try:
                return _verified_result(kwargs)
            finally:
                with lock:
                    active -= 1

    monkeypatch.setattr(signing_service_module, "PDFSigner", SlowSigner)

    async def run_both():
        await asyncio.gather(
            service.sign_pdf_background(job1, SignRequest(embed_ltv=False)),
            service.sign_pdf_background(job2, SignRequest(embed_ltv=False)),
        )

    asyncio.run(run_both())

    assert max_active == 1
    assert job1_obj.status == "completed"
    assert job2_obj.status == "completed"


def test_unconfigured_signing_backend_marks_job_failed(tmp_path, monkeypatch):
    api_settings = _api_settings(
        tmp_path,
        signing_backend="pkcs11",
        pkcs12_path=None,
        pkcs12_password=None,
        pkcs11_pin=None,
        pkcs11_pin_file=None,
    )
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)

    def forbidden(*args, **kwargs):
        raise AssertionError("no signer should be constructed when unconfigured")

    monkeypatch.setattr(signing_service_module, "PDFSigner", forbidden)
    asyncio.run(service.sign_pdf_background(job_id, SignRequest(embed_ltv=False)))

    assert job.status == "failed"
    assert job.error_code == "signing_not_configured"
    assert job.verified is None
    assert job.output_path is None


def test_secrets_never_stored_in_job_repr_or_logs(tmp_path, monkeypatch):
    p12_secret = "super-secret-p12-password"  # noqa: S105
    pdf_secret = "super-secret-pdf-password"  # noqa: S105
    api_settings = _api_settings(
        tmp_path,
        pkcs12_password=SecretStr(p12_secret),
    )
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)

    def failing_p12_signer(path, password):
        raise CertificatePasswordError(f"Incorrect password {password}")

    monkeypatch.setattr(
        signing_service_module,
        "create_pkcs12_signer",
        failing_p12_signer,
    )
    logs: list[str] = []
    sink_id = logger.add(lambda message: logs.append(str(message)), level="DEBUG")
    try:
        asyncio.run(
            service.sign_pdf_background(
                job_id,
                SignRequest(embed_ltv=False, pdf_password=SecretStr(pdf_secret)),
            )
        )
    finally:
        logger.remove(sink_id)

    serialized_job = repr(job) + " " + str(job.__dict__)
    assert p12_secret not in serialized_job
    assert pdf_secret not in serialized_job
    all_logs = "".join(logs)
    assert p12_secret not in all_logs
    assert pdf_secret not in all_logs
    assert job.error_code == "signing_credentials_invalid"
    assert p12_secret not in (job.error or "")
    assert pdf_secret not in (job.error or "")


def test_signing_failure_redacts_secret_values_from_warnings_and_error(tmp_path, monkeypatch):
    pdf_secret = "pdf-secret-redaction"  # noqa: S105
    api_settings = _api_settings(tmp_path)
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())

    class LeakySigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            return SigningResult(
                success=False,
                input_path=kwargs["input_path"],
                output_path=None,
                error=f"failed with {pdf_secret}",
                warnings=[f"warning {pdf_secret}"],
            )

    monkeypatch.setattr(signing_service_module, "PDFSigner", LeakySigner)

    asyncio.run(
        service.sign_pdf_background(
            job_id,
            SignRequest(embed_ltv=False, pdf_password=SecretStr(pdf_secret)),
        )
    )

    assert job.status == "failed"
    assert pdf_secret not in (job.error or "")
    assert pdf_secret not in " ".join(job.warnings)
    assert "[REDACTED]" in (job.error or "")


@pytest.mark.parametrize(
    ("raw_error", "expected_code"),
    [
        ("Signature timestamp (TSA) failed: cannot initialize TSA client", "tsa_failed"),
        (
            "Incorrect password or unable to decrypt PKCS#12 file '/tmp/signer.p12'",
            "signing_credentials_invalid",
        ),
        (
            "File 'doc.pdf' is encrypted and requires a valid password (user or owner password)",
            "pdf_error",
        ),
        ("Incorrect PIN", "token_authentication_failed"),
        ("Token 'SafeNet' not found", "token_unavailable"),
        (
            "Traceback (most recent call last):\n"
            '  File "/tmp/app.py", line 1, in <module>\n'
            "RuntimeError: secret-token-value",
            "signing_failed",
        ),
    ],
)
def test_legacy_raw_signing_result_error_is_classified_and_sanitized(
    tmp_path, monkeypatch, raw_error, expected_code
):
    api_settings = _api_settings(tmp_path)
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())

    class LegacyFailingSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            return SigningResult(
                success=False,
                input_path=kwargs["input_path"],
                output_path=None,
                error=raw_error,
                warnings=[raw_error],
            )

    monkeypatch.setattr(signing_service_module, "PDFSigner", LegacyFailingSigner)
    asyncio.run(service.sign_pdf_background(job_id, SignRequest(embed_ltv=False)))

    assert job.status == "failed"
    assert job.error_code == expected_code
    assert "traceback" not in (job.error or "").lower()
    assert 'File "/tmp/app.py"' not in (job.error or "")
    assert all("traceback" not in warning.lower() for warning in job.warnings)
    assert all('File "/tmp/app.py"' not in warning for warning in job.warnings)


def test_structured_signing_result_error_code_is_preserved(tmp_path, monkeypatch):
    api_settings = _api_settings(tmp_path)
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())

    class StructuredSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            return SigningResult(
                success=False,
                input_path=kwargs["input_path"],
                output_path=None,
                error="PDF cannot be opened",
                error_code="pdf_error",
            )

    monkeypatch.setattr(signing_service_module, "PDFSigner", StructuredSigner)
    asyncio.run(service.sign_pdf_background(job_id, SignRequest(embed_ltv=False)))

    assert job.status == "failed"
    assert job.error_code == "pdf_error"
    assert job.error == "PDF cannot be opened"


def test_injected_configured_settings_used_even_when_global_differs(tmp_path, monkeypatch):
    global_settings = _api_settings(
        tmp_path,
        signing_backend="pkcs11",
        pkcs12_path=None,
        pkcs12_password=None,
        pkcs11_pin=None,
        pkcs11_pin_file=None,
        signing_max_concurrency=3,
    )
    app_settings = _app_settings(tmp_path)
    monkeypatch.setattr(signing_service_module, "get_api_settings", lambda: global_settings)
    monkeypatch.setattr(signing_service_module, "get_settings", lambda: app_settings)
    injected = _api_settings(tmp_path, signing_max_concurrency=2)
    service = SigningService(injected)
    job_id, job = _make_job(service, tmp_path)
    captured: dict = {}

    def fake_create_signer(path, password):
        captured["path"] = path
        captured["password"] = password
        return object()

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", fake_create_signer)

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            return _verified_result(kwargs)

    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)
    asyncio.run(service.sign_pdf_background(job_id, SignRequest(embed_ltv=False)))

    assert job.status == "completed", job.error
    assert captured["path"] == injected.pkcs12_path
    first_semaphore = service._get_semaphore()
    assert first_semaphore is service._get_semaphore()
    assert getattr(first_semaphore, "_initial_value", None) == 2


def test_injected_unconfigured_settings_ignores_configured_global(tmp_path, monkeypatch):
    global_settings = _api_settings(tmp_path)
    app_settings = _app_settings(tmp_path)
    monkeypatch.setattr(signing_service_module, "get_api_settings", lambda: global_settings)
    monkeypatch.setattr(signing_service_module, "get_settings", lambda: app_settings)
    injected_unconfigured = _api_settings(
        tmp_path,
        signing_backend="pkcs11",
        pkcs12_path=None,
        pkcs12_password=None,
        pkcs11_pin=None,
        pkcs11_pin_file=None,
    )
    service = SigningService(injected_unconfigured)
    job_id, job = _make_job(service, tmp_path)

    def forbidden(*args, **kwargs):
        raise AssertionError("global configured settings must not be used")

    monkeypatch.setattr(signing_service_module, "PDFSigner", forbidden)
    asyncio.run(service.sign_pdf_background(job_id, SignRequest(embed_ltv=False)))

    assert job.status == "failed"
    assert job.error_code == "signing_not_configured"


def test_service_without_injection_follows_current_settings_and_semaphore_cache(
    tmp_path, monkeypatch
):
    unconfigured = _api_settings(
        tmp_path,
        signing_backend="pkcs11",
        pkcs12_path=None,
        pkcs12_password=None,
        pkcs11_pin=None,
        pkcs11_pin_file=None,
        signing_max_concurrency=1,
    )
    configured = _api_settings(tmp_path, signing_max_concurrency=1)
    configured_two = _api_settings(tmp_path, signing_max_concurrency=2)
    app_settings = _app_settings(tmp_path)
    state = {"settings": unconfigured}
    monkeypatch.setattr(signing_service_module, "get_api_settings", lambda: state["settings"])
    monkeypatch.setattr(signing_service_module, "get_settings", lambda: app_settings)
    service = SigningService()

    first_id, first_job = _make_job(service, tmp_path, "first.pdf")
    asyncio.run(service.sign_pdf_background(first_id, SignRequest(embed_ltv=False)))
    assert first_job.status == "failed"
    assert first_job.error_code == "signing_not_configured"

    state["settings"] = configured
    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            return _verified_result(kwargs)

    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)
    second_id, second_job = _make_job(service, tmp_path, "second.pdf")
    semaphore_one = service._get_semaphore()
    assert semaphore_one._initial_value == 1
    asyncio.run(service.sign_pdf_background(second_id, SignRequest(embed_ltv=False)))
    assert second_job.status == "completed", second_job.error

    state["settings"] = configured_two
    semaphore_two = service._get_semaphore()
    assert semaphore_two is not semaphore_one
    assert semaphore_two._initial_value == 2
    assert service._get_semaphore() is semaphore_two


def test_receipt_generation_failure_is_nonfatal_warning(tmp_path, monkeypatch):
    api_settings = _api_settings(tmp_path)
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            return _verified_result(kwargs)

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)
    monkeypatch.setattr(
        signing_service_module,
        "build_verification_receipt",
        lambda *args, **kwargs: (_ for _ in ()).throw(ValueError("receipt build boom")),
    )

    request = SignRequest(receipt=True, pdf_password=SecretStr("pdf-secret-value"))
    asyncio.run(service.sign_pdf_background(job_id, request))

    assert job.status == "completed"
    assert job.verified is True
    assert job.receipt_path is None
    assert job.output_path is not None and job.output_path.exists()
    assert any(
        "Verification receipt could not be generated: receipt build boom" in warning
        for warning in job.warnings
    )
    assert "pdf-secret-value" not in " ".join(job.warnings)
    assert request.pdf_password is None


def test_receipt_generated_for_verified_job_without_storing_secrets(tmp_path, monkeypatch):
    api_settings = _api_settings(tmp_path)
    app_settings = _app_settings(tmp_path)
    _configure(monkeypatch, api_settings, app_settings)
    service = SigningService(api_settings)
    job_id, job = _make_job(service, tmp_path)
    captured = {}

    class FakePDFSigner:
        def __init__(self, *args, **kwargs):
            pass

        def sign_pdf(self, **kwargs):
            return _verified_result(kwargs, warnings=["Signing warning"])

    monkeypatch.setattr(signing_service_module, "create_pkcs12_signer", lambda p, pw: object())
    monkeypatch.setattr(signing_service_module, "PDFSigner", FakePDFSigner)

    def fake_receipt(verification, pdf_path, receipt_path, **kwargs):
        captured["verification"] = verification
        captured["pdf_path"] = Path(pdf_path)
        captured["receipt_path"] = Path(receipt_path)
        captured["password"] = kwargs.get("password")
        captured["warnings"] = list(kwargs.get("warnings", []))
        Path(receipt_path).write_bytes(b"%PDF-1.4 receipt")
        return Path(receipt_path)

    monkeypatch.setattr(signing_service_module, "build_verification_receipt", fake_receipt)
    request = SignRequest(receipt=True, pdf_password=SecretStr("pdf-secret-value"))
    asyncio.run(service.sign_pdf_background(job_id, request))

    assert job.status == "completed"
    assert job.receipt_path == job.output_path.with_name(f"{job.output_path.stem}_receipt.pdf")
    assert job.receipt_path.is_file()
    assert captured["password"] == "pdf-secret-value"  # noqa: S105
    assert captured["pdf_path"] == job.output_path
    assert captured["receipt_path"] == job.receipt_path
    assert "Verification receipt" not in " ".join(job.warnings)
    assert "pdf-secret-value" not in str(job)
