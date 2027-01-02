"""Tests for PKCS#12 certificate loading/signing adapters and GUI workers."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from loguru import logger
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from PySide6.QtTest import QSignalSpy

from pdfsigner.core.certificate.pkcs12_certificate import (
    Pkcs12CertificateInfo,
    create_pkcs12_signer,
)
from pdfsigner.core.signer.batch_manager import BatchResult
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance, SigningResult
from pdfsigner.core.signer.signature_fields import list_signature_fields
from pdfsigner.core.token.nss_handler import CertificateInfo
from pdfsigner.exceptions import (
    CertificateExpiredError,
    CertificateLoadError,
    CertificateNotYetValidError,
    CertificatePasswordError,
)
from pdfsigner.gui import services, workers
from pdfsigner.gui.models import CertificateChoice, SignRequest, normalize_pdf_path
from tests.fixtures.form_pdf import create_pdf_with_fields
from tests.fixtures.test_certificates import DEFAULT_P12_PASSWORD, create_basic_pkcs12

pytestmark = pytest.mark.gui


def _make_pdf(path: Path) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=200, height=100)
        page.insert_text((20, 30), "PKCS12 service test")
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _fake_settings(nss_path: Path) -> SimpleNamespace:
    return SimpleNamespace(nss_db_path=nss_path)


@pytest.fixture(scope="module")
def p12_file(tmp_path_factory: pytest.TempPathFactory) -> Path:
    directory = tmp_path_factory.mktemp("gui_p12")
    path, _password = create_basic_pkcs12(directory / "signer.p12")
    return path


def _fake_info() -> Pkcs12CertificateInfo:
    info = CertificateInfo(
        label="PKCS12 Signer",
        subject="CN=PKCS12 Signer,O=Tests",
        issuer="CN=PKCS12 Signer,O=Tests",
        serial_number="abcd1234",
        not_before="2026-01-01T00:00:00+00:00",
        not_after="2030-01-01T00:00:00+00:00",
        can_sign=True,
        pkcs11_id=b"",
    )
    return Pkcs12CertificateInfo(
        info=info,
        days_until_expiry=365,
        is_expiring_soon=False,
        fingerprint_sha256="0" * 64,
        chain_length=1,
        has_chain=False,
    )


class TestModels:
    def test_certificate_choice_defaults_and_selection_key(self, tmp_path: Path) -> None:
        token = CertificateChoice(
            label="Label",
            display_name="Display",
            subject="CN=User",
            issuer="CN=Issuer",
            serial_number="01",
            not_before="2026-01-01T00:00:00+00:00",
            not_after="2027-01-01T00:00:00+00:00",
            pkcs11_id=b"token-id",
            days_until_expiry=30,
        )
        assert token.source == "token"
        assert token.p12_path is None
        assert token.selection_key == ("token", None, b"token-id")

        p12 = tmp_path / "signer.p12"
        pkcs = CertificateChoice(
            label="Label",
            display_name="Display",
            subject="CN=User",
            issuer="CN=Issuer",
            serial_number="01",
            not_before="2026-01-01T00:00:00+00:00",
            not_after="2027-01-01T00:00:00+00:00",
            pkcs11_id=b"",
            days_until_expiry=30,
            source="pkcs12",
            p12_path=p12,
        )
        assert pkcs.selection_key == ("pkcs12", p12, b"")
        assert pkcs.selection_key != token.selection_key

    def test_sign_request_defaults_and_secret_repr(self) -> None:
        request = SignRequest(files=[Path("a.pdf")])
        assert request.certificate_source == "token"
        assert request.p12_path is None
        assert request.p12_password == ""
        assert request.pin == ""
        assert request.overwrite is False
        assert request.pdf_passwords == {}

        secret_request = SignRequest(
            files=[Path("a.pdf")],
            pin="pin-secret",
            certificate_source="pkcs12",
            p12_path=Path("cert.p12"),
            p12_password="p12-secret",  # noqa: S106
            pdf_passwords={Path("a.pdf"): "pdf-secret"},
        )
        rendered = repr(secret_request)
        assert "pin-secret" not in rendered
        assert "p12-secret" not in rendered
        assert "pdf-secret" not in rendered
        assert "pkcs12" in rendered


class TestFriendlyErrors:
    def test_pkcs12_error_mapping_is_specific_and_actionable(self) -> None:
        password = services.friendly_error_message(
            CertificatePasswordError("Incorrect password or unable to decrypt")
        )
        assert "Incorrect password" in password
        assert "Check the PKCS#12 password" in password

        load = services.friendly_error_message(CertificateLoadError("Malformed PKCS#12"))
        assert "Malformed PKCS#12" in load
        assert "valid PKCS#12" in load

        expired = services.friendly_error_message(
            CertificateExpiredError("Old Signer", "2025-01-01T00:00:00+00:00")
        )
        assert "Old Signer" in expired
        assert "expired" in expired
        assert "still valid" in expired

        future = services.friendly_error_message(
            CertificateNotYetValidError("Certificate 'Future' is not yet valid")
        )
        assert "not yet valid" in future
        assert "validity period has started" in future


class TestLoadCertificatesPkcs12:
    def test_loads_pkcs12_without_nss_or_pin(
        self,
        p12_file: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def exploding_handler(*args: object, **kwargs: object) -> object:
            raise AssertionError("NSSHandler must not be used for PKCS#12")

        monkeypatch.setattr(services, "NSSHandler", exploding_handler)

        certs = services.load_certificates(
            dry_run=False,
            pin=None,
            nss_db_path=tmp_path / "unused.nss",
            p12_path=p12_file,
            p12_password=DEFAULT_P12_PASSWORD,
        )

        assert len(certs) == 1
        cert = certs[0]
        assert cert.source == "pkcs12"
        assert cert.p12_path == p12_file
        assert cert.pkcs11_id == b""
        assert cert.display_name == "Test Signer"
        assert cert.subject.startswith("CN=Test Signer")
        assert cert.can_sign is True
        assert cert.days_until_expiry > 0
        assert cert.is_expiring_soon is False

    def test_wrong_password_raises_typed_error_without_nss(
        self,
        p12_file: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def exploding_handler(*args: object, **kwargs: object) -> object:
            raise AssertionError("NSSHandler must not be used for PKCS#12")

        monkeypatch.setattr(services, "NSSHandler", exploding_handler)

        with pytest.raises(CertificatePasswordError):
            services.load_certificates(
                dry_run=False,
                p12_path=p12_file,
                p12_password="wrong-password",  # noqa: S106
            )

    def test_load_errors_are_distinct(self, tmp_path: Path) -> None:
        malformed = tmp_path / "broken.p12"
        malformed.write_bytes(b"not a pkcs12 bundle")
        with pytest.raises(CertificateLoadError):
            services.load_certificates(dry_run=False, p12_path=malformed, p12_password="x")  # noqa: S106

        missing = tmp_path / "missing.p12"
        with pytest.raises(CertificateLoadError):
            services.load_certificates(dry_run=False, p12_path=missing, p12_password="x")  # noqa: S106

        now = datetime.now(UTC)
        expired, password = create_basic_pkcs12(
            tmp_path / "expired.p12",
            not_before=now - timedelta(days=30),
            not_after=now - timedelta(days=1),
        )
        with pytest.raises(CertificateExpiredError):
            services.load_certificates(dry_run=False, p12_path=expired, p12_password=password)

        future, password = create_basic_pkcs12(
            tmp_path / "future.p12",
            not_before=now + timedelta(days=2),
            not_after=now + timedelta(days=365),
        )
        with pytest.raises(CertificateNotYetValidError):
            services.load_certificates(dry_run=False, p12_path=future, p12_password=password)

    def test_dry_run_ignores_pkcs12_and_keeps_mock(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        missing = tmp_path / "does-not-exist.p12"
        certs = services.load_certificates(
            dry_run=True,
            p12_path=missing,
            p12_password="ignored",  # noqa: S106
        )
        assert len(certs) == 2
        assert all(cert.source == "token" and cert.p12_path is None for cert in certs)

    def test_choice_conversion_from_pkcs12_info(self, tmp_path: Path) -> None:
        path = tmp_path / "bundle.p12"
        choice = services.certificate_choice_from_pkcs12(_fake_info(), path)
        assert choice.source == "pkcs12"
        assert choice.p12_path == path
        assert choice.pkcs11_id == b""
        assert choice.label == "PKCS12 Signer"
        assert choice.display_name == "PKCS12 Signer"
        assert choice.days_until_expiry == 365


class TestSignFilesPkcs12:
    def test_pkcs12_signing_skips_pin_nss_and_creates_signer_once(
        self,
        p12_file: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pdf_one = _make_pdf(tmp_path / "one.pdf")
        pdf_two = _make_pdf(tmp_path / "two.pdf")
        sentinel_signer = object()
        signer_calls: list[tuple[Path, str]] = []
        constructed: dict[str, object] = {}

        def fake_create_signer(path: Path, password: str) -> object:
            signer_calls.append((Path(path), password))
            return sentinel_signer

        def exploding_handler(*args: object, **kwargs: object) -> object:
            raise AssertionError("NSSHandler must not be used for PKCS#12")

        class FakeBatchManager:
            def __init__(self, *args: object, **kwargs: object) -> None:
                constructed["args"] = args
                constructed["kwargs"] = kwargs
                constructed["signer"] = kwargs.get("signer")

            def sign_batch(self, **kwargs: object) -> BatchResult:
                constructed["batch_kwargs"] = kwargs
                return BatchResult(
                    total=2,
                    successful=2,
                    failed=0,
                    results=[
                        SigningResult(
                            success=True,
                            input_path=pdf_one,
                            output_path=pdf_one.with_name("one_signed.pdf"),
                        ),
                        SigningResult(
                            success=True,
                            input_path=pdf_two,
                            output_path=pdf_two.with_name("two_signed.pdf"),
                        ),
                    ],
                )

        monkeypatch.setattr(services, "create_pkcs12_signer", fake_create_signer)
        monkeypatch.setattr(services, "NSSHandler", exploding_handler)
        monkeypatch.setattr(services, "BatchManager", FakeBatchManager)
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / "default.nss"),
        )

        request = SignRequest(
            files=[pdf_one, pdf_two],
            pin="should-be-cleared",
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=p12_file,
            p12_password=DEFAULT_P12_PASSWORD,
            overwrite=True,
            reason="Approval",
            pdf_passwords={pdf_one: "pdf-secret"},
        )

        outcome = services.sign_files(request)

        assert outcome.all_successful is True
        assert len(signer_calls) == 1
        assert signer_calls[0] == (p12_file, DEFAULT_P12_PASSWORD)
        assert constructed["args"] == ()
        batch_kwargs_ctor = constructed["kwargs"]
        assert isinstance(batch_kwargs_ctor, dict)
        assert batch_kwargs_ctor["signer"] is sentinel_signer
        assert "lta_handler" in batch_kwargs_ctor
        assert constructed["signer"] is sentinel_signer
        batch_kwargs = constructed["batch_kwargs"]
        assert isinstance(batch_kwargs, dict)
        assert batch_kwargs["pdf_files"] == [pdf_one, pdf_two]
        assert batch_kwargs["overwrite"] is True
        assert batch_kwargs["reason"] == "Approval"
        assert batch_kwargs["passwords"] == {normalize_pdf_path(pdf_one): "pdf-secret"}

        assert request.pin == ""
        assert request.p12_password == ""
        assert request.pdf_passwords == {}

    def test_wrong_password_raises_and_clears_secrets(
        self,
        p12_file: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pdf = _make_pdf(tmp_path / "wrong-password.pdf")
        batch_constructed: list[object] = []

        def exploding_handler(*args: object, **kwargs: object) -> object:
            raise AssertionError("NSSHandler must not be used for PKCS#12")

        class ExplodingBatchManager:
            def __init__(self, *args: object, **kwargs: object) -> None:
                batch_constructed.append((args, kwargs))

        monkeypatch.setattr(services, "NSSHandler", exploding_handler)
        monkeypatch.setattr(services, "BatchManager", ExplodingBatchManager)
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / "default.nss"),
        )
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=p12_file,
            p12_password="wrong-password",  # noqa: S106
            pdf_passwords={pdf: "pdf-secret"},
        )

        with pytest.raises(CertificatePasswordError):
            services.sign_files(request)

        assert batch_constructed == []
        assert request.pin == ""
        assert request.p12_password == ""
        assert request.pdf_passwords == {}

    def test_signer_creation_error_clears_secrets(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pdf = _make_pdf(tmp_path / "load-error.pdf")
        p12 = tmp_path / "broken.p12"
        calls: list[tuple[Path, str]] = []

        def failing_signer(path: Path, password: str) -> object:
            calls.append((Path(path), password))
            raise CertificateLoadError("Unsupported key algorithm")

        monkeypatch.setattr(services, "create_pkcs12_signer", failing_signer)
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / "default.nss"),
        )
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=p12,
            p12_password="top-secret",  # noqa: S106
            pin="leaked-pin",
            pdf_passwords={pdf: "pdf-secret"},
        )

        with pytest.raises(CertificateLoadError, match="Unsupported key algorithm"):
            services.sign_files(request)

        assert len(calls) == 1
        assert request.pin == ""
        assert request.p12_password == ""
        assert request.pdf_passwords == {}

    def test_missing_pkcs12_path_raises_before_pin_validation(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pdf = _make_pdf(tmp_path / "missing-path.pdf")
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / "default.nss"),
        )
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=None,
            p12_password="secret",  # noqa: S106
        )
        with pytest.raises(CertificateLoadError, match="No PKCS#12 certificate"):
            services.sign_files(request)
        assert request.p12_password == ""

    def test_batch_error_clears_secrets(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pdf = _make_pdf(tmp_path / "batch-error.pdf")
        p12 = tmp_path / "signer.p12"
        monkeypatch.setattr(
            services,
            "create_pkcs12_signer",
            lambda path, password: object(),
        )

        class FailingBatchManager:
            def __init__(self, *args: object, **kwargs: object) -> None:
                pass

            def sign_batch(self, **kwargs: object) -> BatchResult:
                raise RuntimeError("batch exploded")

        monkeypatch.setattr(services, "BatchManager", FailingBatchManager)
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / "default.nss"),
        )
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=p12,
            p12_password="top-secret",  # noqa: S106
            pin="leaked-pin",
        )

        with pytest.raises(RuntimeError, match="batch exploded"):
            services.sign_files(request)

        assert request.pin == ""
        assert request.p12_password == ""

    def test_logs_never_contain_pkcs12_password(
        self,
        p12_file: Path,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pdf = _make_pdf(tmp_path / "logs.pdf")
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / "default.nss"),
        )
        messages: list[str] = []
        sink_id = logger.add(lambda message: messages.append(str(message)), level="DEBUG")
        try:
            request = SignRequest(
                files=[pdf],
                dry_run=False,
                certificate_source="pkcs12",
                p12_path=p12_file,
                p12_password="DO-NOT-LOG-THIS",  # noqa: S106
            )
            with pytest.raises(CertificatePasswordError):
                services.sign_files(request)
        finally:
            logger.remove(sink_id)
        assert all("DO-NOT-LOG-THIS" not in message for message in messages)


class TestPkcs12Workers:
    def test_list_worker_forwards_p12_and_clears_secrets(
        self,
        qapp: object,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        captured: dict[str, object] = {}
        expected = [_fake_info()]

        def fake_load_certificates(**kwargs: object) -> list[object]:
            captured.update(kwargs)
            return expected

        monkeypatch.setattr(workers, "load_certificates", fake_load_certificates)
        p12_path = tmp_path / "bundle.p12"
        worker = workers.ListCertificatesWorker(
            dry_run=False,
            p12_path=p12_path,
            p12_password="p12-secret",  # noqa: S106
        )
        finished = QSignalSpy(worker.finished)
        failed = QSignalSpy(worker.failed)
        rejected = QSignalSpy(worker.password_rejected)

        worker.run()

        assert captured["p12_path"] == p12_path
        assert captured["p12_password"] == "p12-secret"  # noqa: S105
        assert captured["pin"] is None
        assert worker._p12_password is None
        assert worker._pin is None
        assert finished.count() == 1
        assert finished.at(0)[0] == expected
        assert failed.count() == 0
        assert rejected.count() == 0

    def test_list_worker_emits_password_rejected_and_clears(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        messages: list[str] = []
        sink_id = logger.add(lambda message: messages.append(str(message)), level="DEBUG")

        def fake_load_certificates(**kwargs: object) -> list[object]:
            raise CertificatePasswordError("Unable to decrypt PKCS#12 file")

        monkeypatch.setattr(workers, "load_certificates", fake_load_certificates)
        try:
            worker = workers.ListCertificatesWorker(
                dry_run=False,
                p12_path=Path("bundle.p12"),
                p12_password="don't-log-me",  # noqa: S106
            )
            finished = QSignalSpy(worker.finished)
            failed = QSignalSpy(worker.failed)
            rejected = QSignalSpy(worker.password_rejected)

            worker.run()
        finally:
            logger.remove(sink_id)

        assert rejected.count() == 1
        assert "Unable to decrypt" in rejected.at(0)[0]
        assert finished.count() == 0
        assert failed.count() == 0
        assert worker._p12_password is None
        assert all("don't-log-me" not in message for message in messages)

    def test_sign_worker_accepts_p12_params_forwards_overwrite_and_clears(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        p12 = Path("bundle.p12")
        pdf = Path("doc.pdf")
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            overwrite=True,
            certificate_source="pkcs12",
            pin="leaked-pin",
            pdf_passwords={pdf: "pdf-secret"},
        )
        captured: dict[str, object] = {}

        def fake_sign_files(req: SignRequest, *, progress_callback, cancel_event):
            captured["request"] = req
            captured["pin"] = req.pin
            captured["p12_password"] = req.p12_password
            captured["certificate_source"] = req.certificate_source
            captured["p12_path"] = req.p12_path
            captured["overwrite"] = req.overwrite
            captured["pdf_passwords"] = dict(req.pdf_passwords)
            raise CertificatePasswordError("Wrong PKCS#12 password")

        monkeypatch.setattr(workers, "sign_files", fake_sign_files)
        worker = workers.SignWorker(
            request,
            p12_path=p12,
            p12_password="p12-secret",  # noqa: S106
        )
        finished = QSignalSpy(worker.finished)
        failed = QSignalSpy(worker.failed)
        rejected = QSignalSpy(worker.password_rejected)

        worker.run()

        assert captured["pin"] == "leaked-pin"
        assert captured["p12_password"] == "p12-secret"  # noqa: S105
        assert request.certificate_source == "pkcs12"
        assert captured["p12_path"] == p12
        assert captured["overwrite"] is True
        assert captured["pdf_passwords"] == {normalize_pdf_path(pdf): "pdf-secret"}
        assert rejected.count() == 1
        assert "Wrong PKCS#12 password" in rejected.at(0)[0]
        assert finished.count() == 0
        assert failed.count() == 0
        assert request.pin == ""
        assert request.p12_password == ""
        assert request.pdf_passwords == {}
        assert worker._p12_password is None

    def test_sign_worker_clears_secrets_on_generic_error(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pdf = Path("doc.pdf")
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=Path("bundle.p12"),
            p12_password="p12-secret",  # noqa: S106
            pin="pin-secret",
            pdf_passwords={pdf: "pdf-secret"},
        )

        def fake_sign_files(req: SignRequest, *, progress_callback, cancel_event):
            assert req.p12_password == "p12-secret"  # noqa: S105
            assert req.pdf_passwords == {normalize_pdf_path(pdf): "pdf-secret"}
            raise RuntimeError("signing exploded")

        monkeypatch.setattr(workers, "sign_files", fake_sign_files)
        worker = workers.SignWorker(request)
        failed = QSignalSpy(worker.failed)
        rejected = QSignalSpy(worker.password_rejected)

        worker.run()

        assert failed.count() == 1
        assert rejected.count() == 0
        assert request.pin == ""
        assert request.p12_password == ""
        assert request.pdf_passwords == {}
        assert worker._p12_password is None

    def test_sign_worker_forwards_overwrite_and_success_clears(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from pdfsigner.gui.models import SignOutcome

        request = SignRequest(files=[Path("a.pdf")], overwrite=True)
        result = SignOutcome(total=1, successful=1, failed=0)
        captured: dict[str, object] = {}

        def fake_sign_files(req: SignRequest, *, progress_callback, cancel_event):
            captured["overwrite"] = req.overwrite
            return result

        monkeypatch.setattr(workers, "sign_files", fake_sign_files)
        worker = workers.SignWorker(request)
        finished = QSignalSpy(worker.finished)

        worker.run()

        assert captured["overwrite"] is True
        assert finished.count() == 1
        assert finished.at(0)[0] == result
        assert request.pin == ""
        assert request.p12_password == ""


class TestStartWorkerPasswordRejectedCleanup:
    def test_password_rejected_quits_thread_and_cleans_registry(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import time

        from PySide6.QtCore import QCoreApplication, QObject, QThread

        def fake_load_certificates(**kwargs: object) -> list[object]:
            raise CertificatePasswordError("Wrong password")

        monkeypatch.setattr(workers, "load_certificates", fake_load_certificates)
        parent = QObject()
        registry: set[QThread] = set()
        rejected: list[str] = []
        worker = workers.ListCertificatesWorker(
            dry_run=False,
            p12_path=Path("bundle.p12"),
            p12_password="secret",  # noqa: S106
        )
        worker.password_rejected.connect(rejected.append)

        workers.start_worker(worker, parent, registry)
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and (registry or not rejected):
            QCoreApplication.processEvents()
            time.sleep(0.005)
        QCoreApplication.processEvents()
        assert rejected
        assert registry == set()


class TestSignFilesSignatureFieldPropagation:
    def test_pkcs12_batch_receives_field_and_replace_flag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pdf = _make_pdf(tmp_path / "field.pdf")
        captured: dict[str, object] = {}

        class FakeBatchManager:
            def __init__(self, *args: object, **kwargs: object) -> None:
                pass

            def sign_batch(self, **kwargs: object) -> BatchResult:
                captured.update(kwargs)
                return BatchResult(
                    total=1,
                    successful=1,
                    failed=0,
                    results=[
                        SigningResult(
                            success=True,
                            input_path=pdf,
                            output_path=pdf.with_name("field_signed.pdf"),
                        )
                    ],
                )

        monkeypatch.setattr(services, "create_pkcs12_signer", lambda *a, **k: object())

        def exploding_handler(*args: object, **kwargs: object) -> object:
            raise AssertionError("NSSHandler must not be used for PKCS#12")

        monkeypatch.setattr(services, "NSSHandler", exploding_handler)
        monkeypatch.setattr(services, "BatchManager", FakeBatchManager)
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / "default.nss"),
        )
        appearance = SignatureAppearance(visible=True, page="last")
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=tmp_path / "signer.p12",
            p12_password="p12-secret",  # noqa: S106
            appearance=appearance,
            field_name="Sig1",
            replace_field_appearance=True,
            overwrite=True,
            pdf_passwords={pdf: "pdf-secret"},
        )
        outcome = services.sign_files(request)
        assert outcome.all_successful is True
        assert captured["field_name"] == "Sig1"
        assert isinstance(captured["appearance"], SignatureAppearance)
        assert captured["appearance"].replace_field_appearance is True
        assert appearance.replace_field_appearance is False
        assert captured["overwrite"] is True
        assert captured["passwords"] == {normalize_pdf_path(pdf): "pdf-secret"}

    def test_dry_run_mock_receives_field_and_replace_flag(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        pdf = _make_pdf(tmp_path / "dry.pdf")
        captured: dict[str, object] = {}

        class FakeMockManager:
            def __init__(self, *args: object, **kwargs: object) -> None:
                pass

            def sign_batch(self, **kwargs: object) -> BatchResult:
                captured.update(kwargs)
                return BatchResult(
                    total=1,
                    successful=1,
                    failed=0,
                    results=[
                        SigningResult(
                            success=True,
                            input_path=pdf,
                            output_path=pdf.with_name("dry_signed.pdf"),
                        )
                    ],
                )

        monkeypatch.setattr(services, "MockBatchManager", FakeMockManager)
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / "default.nss"),
        )
        request = SignRequest(
            files=[pdf],
            dry_run=True,
            simulation_delay=0,
            appearance=SignatureAppearance(visible=True),
            field_name="Sig2",
            replace_field_appearance=True,
            overwrite=True,
            pdf_passwords={pdf: "pdf-secret"},
        )
        outcome = services.sign_files(request)
        assert outcome.all_successful is True
        assert captured["field_name"] == "Sig2"
        assert captured["appearance"].replace_field_appearance is True
        assert captured["overwrite"] is True
        assert captured["passwords"] == {normalize_pdf_path(pdf): "pdf-secret"}

    def test_form_fill_only_encrypted_existing_field_signs_with_user_password(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        p12_path, p12_password = create_basic_pkcs12(tmp_path / "signer.p12")
        pdf = create_pdf_with_fields(
            tmp_path / "form_fill_only.pdf",
            [{"name": "Sig1", "page": 0, "rect": (72, 72, 272, 132)}],
            pages=1,
            user_password="user-secret",  # noqa: S106
            owner_password="owner-secret",  # noqa: S106
            permissions=StandardPermissions.ALLOW_FORM_FILLING,
        )
        settings = SimpleNamespace(
            nss_db_path=tmp_path / "default.nss",
            output_suffix="_signed",
            output_overwrite=False,
            ltv_enabled=False,
            ltv_fail_open=True,
            ltv_ocsp_timeout=10,
            ltv_crl_timeout=30,
            ltv_prefer_ocsp=True,
            archive_ts_enabled=False,
            archive_ts_auto=False,
            tsa_url="",
            archive_ts_tsa_urls=[],
            signature_template="",
        )
        monkeypatch.setattr("pdfsigner.core.signer.pdf_signer.get_settings", lambda: settings)
        monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
        monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)
        monkeypatch.setattr(
            services,
            "create_pkcs12_signer",
            lambda path, password: create_pkcs12_signer(Path(path), password),
        )
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=p12_path,
            p12_password=p12_password,
            appearance=SignatureAppearance(visible=False),
            field_name="Sig1",
            overwrite=False,
            pdf_passwords={pdf: "user-secret"},
        )

        outcome = services.sign_files(request)

        assert outcome.all_successful is True
        output = tmp_path / "form_fill_only_signed.pdf"
        assert output.exists()
        fields = list_signature_fields(output, password="user-secret")  # noqa: S106
        assert [field.name for field in fields] == ["Sig1"]
        assert fields[0].is_signed is True
