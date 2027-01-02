"""Tests and audit checks for the PySide6 GUI foundation.

Covers data models, service adapters (dry-run and mocked real mode), Qt
workers, config persistence, recent files, theming, PDF preview helpers and
guards against legacy GTK/PyQt imports.
"""

from __future__ import annotations

import ast
import json
import re
import sys
import threading
import time
import tomllib
import types
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from pydantic import SecretStr
from PySide6.QtCore import QCoreApplication, QObject, Qt, QThread
from PySide6.QtGui import QPalette
from PySide6.QtTest import QSignalSpy

import pdfsigner.core.mock.mock_nss as mock_nss
from pdfsigner.core.signer.batch_manager import BatchProgress, BatchResult
from pdfsigner.core.signer.pdf_signer import SignatureAppearance, SigningResult
from pdfsigner.core.token.cert_selector import ValidCertificate
from pdfsigner.core.token.nss_handler import CertificateInfo
from pdfsigner.core.validator.pdf_validator import ValidationResult
from pdfsigner.exceptions import (
    CertificateNotFoundError,
    NSSConfigError,
    TokenAuthenticationError,
    TokenNotFoundError,
)
from pdfsigner.gui import pdf_preview, recent_files, services, settings_store, theme, workers
from pdfsigner.gui.models import (
    CertificateChoice,
    ProgressInfo,
    SignFileResult,
    SignOutcome,
    SignRequest,
)

pytestmark = pytest.mark.gui


def _make_pdf(path: Path, pages: int = 1) -> Path:
    doc = fitz.open()
    try:
        for index in range(pages):
            page = doc.new_page(width=200, height=100)
            page.insert_text((20, 30), f"PDFSigner test page {index + 1}")
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _pdf_page_count(path: Path) -> int:
    doc = fitz.open(path)
    try:
        return int(doc.page_count)
    finally:
        doc.close()


def _pump_until(predicate, timeout: float = 5.0) -> bool:  # type: ignore[no-untyped-def]
    deadline = time.monotonic() + timeout
    while not predicate() and time.monotonic() < deadline:
        QCoreApplication.processEvents()
        time.sleep(0.005)
    return bool(predicate())


def _fake_handler_class(
    events: list[object],
    instances: list[object],
    *,
    fail_stage: str | None = None,
    error: BaseException | None = None,
    close_error: BaseException | None = None,
):  # type: ignore[no-untyped-def]
    class FakeHandler:
        def __init__(self, *args, **kwargs):
            self.args = args
            self.kwargs = kwargs
            instances.append(self)
            events.append("init")

        def _fail_if(self, stage: str) -> None:
            if fail_stage == stage:
                if error is None:
                    raise RuntimeError(f"test misconfigured failure at {stage}")
                raise error

        def initialize(self) -> None:
            events.append("initialize")
            self._fail_if("initialize")

        def connect_token(self) -> None:
            events.append("connect_token")
            self._fail_if("connect_token")

        def authenticate(self, pin: str) -> None:
            self.pin = pin
            events.append(f"authenticate:{pin}")
            self._fail_if("authenticate")

        def close(self) -> None:
            events.append("close")
            if close_error is not None:
                raise close_error

    return FakeHandler


def _valid_cert(
    *,
    label: str = "Label",
    subject: str = "CN=Alice, O=Org",
    issuer: str = "CN=Issuer CA, O=Org",
    serial: str = "1234",
    pkcs11_id: bytes = b"\x01\x02",
    days: int = 100,
    expiring: bool = False,
    can_sign: bool = True,
) -> ValidCertificate:
    info = CertificateInfo(
        label=label,
        subject=subject,
        issuer=issuer,
        serial_number=serial,
        not_before="2026-01-01T00:00:00+00:00",
        not_after="2027-01-01T00:00:00+00:00",
        can_sign=can_sign,
        pkcs11_id=pkcs11_id,
    )
    return ValidCertificate(
        info=info,
        days_until_expiry=days,
        is_expiring_soon=expiring,
    )


def _fake_settings(
    nss_path: Path,
    *,
    recent_enabled: bool = True,
    recent_limit: int = 10,
) -> SimpleNamespace:
    return SimpleNamespace(
        nss_db_path=nss_path,
        recent_files_enabled=recent_enabled,
        recent_files_limit=recent_limit,
    )


def _choice(**overrides: object) -> CertificateChoice:
    fields: dict[str, object] = {
        "label": "Label",
        "display_name": "Display",
        "subject": "CN=User",
        "issuer": "CN=Issuer, O=Org",
        "serial_number": "01",
        "not_before": "2026-01-01T00:00:00+00:00",
        "not_after": "2027-01-01T00:00:00+00:00",
        "pkcs11_id": b"id",
        "days_until_expiry": 30,
    }
    fields.update(overrides)
    return CertificateChoice(**fields)  # type: ignore[arg-type]


# ---------------------------------------------------------------------------
# 1. Models
# ---------------------------------------------------------------------------


class TestModels:
    @pytest.mark.parametrize(
        ("issuer", "expected"),
        [
            ("CN=Test CA, O=Org, C=AR", "Test CA"),
            ("O=Org, CN=Middle CA, C=AR", "Middle CA"),
            ("C=AR, O=Org, CN=Last CA", "Last CA"),
            ("cn=Lower CA, O=Org", "Lower CA"),
            ("O=Org Without CN, C=AR", "O=Org Without CN, C=AR"),
            ("", ""),
        ],
    )
    def test_certificate_choice_issuer_name(self, issuer: str, expected: str) -> None:
        assert _choice(issuer=issuer).issuer_name == expected

    @pytest.mark.parametrize(
        ("completed", "failed", "expected"),
        [(0, 0, 0), (2, 1, 3), (5, 0, 5), (0, 4, 4)],
    )
    def test_progress_info_done(self, completed: int, failed: int, expected: int) -> None:
        info = ProgressInfo(total=10, completed=completed, failed=failed)
        assert info.done == expected
        assert info.total == 10

    def test_sign_request_overwrite_and_warnings_defaults(self) -> None:
        request = SignRequest(files=[Path("a.pdf")])
        assert request.overwrite is False
        result = SignFileResult(
            success=True,
            input_path=Path("a.pdf"),
            output_path=Path("a_signed.pdf"),
        )
        assert result.warnings == []
        warned = SignFileResult(
            success=True,
            input_path=Path("b.pdf"),
            output_path=Path("b_signed.pdf"),
            warnings=["LTV skipped"],
        )
        other = SignFileResult(
            success=True,
            input_path=Path("c.pdf"),
            output_path=Path("c_signed.pdf"),
            warnings=["LTV skipped", "Archive timestamp skipped"],
        )
        outcome = SignOutcome(total=3, successful=3, failed=0, results=[result, warned, other])
        assert outcome.warnings == ["LTV skipped", "Archive timestamp skipped"]

    def test_sign_outcome_all_successful_and_failed_files(self) -> None:
        ok = SignFileResult(
            success=True,
            input_path=Path("a.pdf"),
            output_path=Path("a_signed.pdf"),
        )
        bad = SignFileResult(
            success=False,
            input_path=Path("b.pdf"),
            output_path=None,
            error="boom",
        )
        outcome = SignOutcome(total=2, successful=1, failed=1, results=[ok, bad])
        assert outcome.all_successful is False
        assert outcome.failed_files == [bad]

        good = SignOutcome(total=1, successful=1, failed=0, results=[ok])
        assert good.all_successful is True
        assert good.failed_files == []

        incomplete = SignOutcome(total=2, successful=1, failed=0, results=[ok])
        assert incomplete.all_successful is False

        cancelled = SignOutcome(
            total=1,
            successful=1,
            failed=0,
            results=[ok],
            cancelled=True,
        )
        assert cancelled.all_successful is False

        empty = SignOutcome(total=0, successful=0, failed=0)
        assert empty.all_successful is True
        assert empty.failed_files == []


# ---------------------------------------------------------------------------
# 2. friendly_error_message
# ---------------------------------------------------------------------------


class TestFriendlyErrorMessages:
    def test_token_not_found_adds_pkcs11_hint(self) -> None:
        message = services.friendly_error_message(TokenNotFoundError("No SafeNet token"))
        assert "No SafeNet token" in message
        assert "PKCS#11" in message
        assert "token" in message.lower()

        fallback = services.friendly_error_message(TokenNotFoundError("   "))
        assert "USB token not detected" in fallback
        assert "PKCS#11" in fallback

    def test_nss_config_error_adds_preferences_hint(self) -> None:
        message = services.friendly_error_message(NSSConfigError("/missing/nss"))
        assert "/missing/nss" in message
        assert "Preferences" in message
        assert "Ctrl+," in message

    def test_token_authentication_error_returns_message(self) -> None:
        assert services.friendly_error_message(TokenAuthenticationError("Wrong PIN")) == "Wrong PIN"
        assert (
            services.friendly_error_message(TokenAuthenticationError("  Wrong PIN  "))
            == "Wrong PIN"
        )
        assert (
            services.friendly_error_message(TokenAuthenticationError(""))
            == "Incorrect PIN or authentication failed."
        )

    def test_certificate_not_found_adds_expiry_and_signing_hint(self) -> None:
        message = services.friendly_error_message(CertificateNotFoundError("none found"))
        assert "none found" in message
        assert "expired" in message
        assert "signing certificate" in message

    def test_generic_exception_returns_message_or_class_name(self) -> None:
        assert services.friendly_error_message(ValueError("boom")) == "boom"
        assert services.friendly_error_message(ValueError("   ")) == "ValueError"
        assert services.friendly_error_message(ValueError()) == "ValueError"

        class CustomProblemError(Exception):
            pass

        assert services.friendly_error_message(CustomProblemError()) == "CustomProblemError"


# ---------------------------------------------------------------------------
# 3. load_certificates
# ---------------------------------------------------------------------------


class TestLoadCertificates:
    def test_dry_run_returns_two_normalized_certificates(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(mock_nss, "time", SimpleNamespace(sleep=lambda _seconds: None))

        certs = services.load_certificates(dry_run=True)

        assert len(certs) == 2
        assert all(isinstance(cert, CertificateChoice) for cert in certs)
        assert [cert.display_name for cert in certs] == [
            "John Smith (TEST)",
            "Jane Doe (TEST)",
        ]
        for cert in certs:
            assert cert.label == cert.display_name
            assert cert.display_name
            assert cert.subject.startswith("CN=")
            assert cert.issuer == "CN=Test CA, O=Certificate Authority, C=AR"
            assert cert.issuer_name == "Test CA"
            assert cert.serial_number == "1234567890ABCDEF"
            assert isinstance(cert.pkcs11_id, bytes)
            assert cert.pkcs11_id == b"MOCK_CERT_ID"
            assert cert.days_until_expiry == 365
            assert cert.is_expiring_soon is False
            assert cert.can_sign is True
            assert datetime.fromisoformat(cert.not_before) < datetime.fromisoformat(cert.not_after)
            assert datetime.fromisoformat(cert.not_before).tzinfo is not None
            assert datetime.fromisoformat(cert.not_after).tzinfo is not None

    def test_dry_run_accepts_missing_or_short_pin(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(mock_nss, "time", SimpleNamespace(sleep=lambda _seconds: None))
        assert len(services.load_certificates(dry_run=True, pin=None)) == 2
        assert len(services.load_certificates(dry_run=True, pin="1")) == 2
        assert len(services.load_certificates(dry_run=True, pin="1234")) == 2

    def test_dry_run_no_certificates_raises_not_found(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(mock_nss, "time", SimpleNamespace(sleep=lambda _seconds: None))
        monkeypatch.setattr(services.MockNSSHandler, "get_certificates", lambda self: [])

        with pytest.raises(CertificateNotFoundError, match="simulated"):
            services.load_certificates(dry_run=True)

    def test_real_mode_order_normalization_and_close(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[object] = []
        instances: list[object] = []
        selector_calls: list[object] = []
        nss_path = tmp_path / "nss"
        cert_a = _valid_cert(
            label="Label A",
            subject="CN=Alice, O=Org",
            issuer="CN=CA One",
            serial="SN1",
            pkcs11_id=b"\x01\x02",
            days=100,
            can_sign=True,
        )
        cert_b = _valid_cert(
            label="Label B",
            subject="O=Org, CN=Bob",
            issuer="O=Org, CN=CA Two",
            serial="SN2",
            pkcs11_id=b"\x03\x04",
            days=10,
            expiring=True,
            can_sign=False,
        )

        class FakeSelector:
            def __init__(self, handler: object) -> None:
                self.handler = handler
                selector_calls.append(("init", handler))

            def get_valid_certificates(self) -> list[ValidCertificate]:
                selector_calls.append(("list", self.handler))
                return [cert_a, cert_b]

        monkeypatch.setattr(services, "NSSHandler", _fake_handler_class(events, instances))
        monkeypatch.setattr(services, "CertificateSelector", FakeSelector)

        certs = services.load_certificates(
            dry_run=False,
            pin="1234",
            nss_db_path=nss_path,
        )

        assert events == ["init", "initialize", "connect_token", "authenticate:1234", "close"]
        assert len(instances) == 1
        assert instances[0].kwargs == {"nss_db_path": nss_path}  # type: ignore[attr-defined]
        assert selector_calls == [("init", instances[0]), ("list", instances[0])]
        assert [cert.label for cert in certs] == ["Label A", "Label B"]
        assert [cert.display_name for cert in certs] == ["Alice", "Bob"]
        assert certs[0].subject == "CN=Alice, O=Org"
        assert certs[0].issuer == "CN=CA One"
        assert certs[0].issuer_name == "CA One"
        assert certs[0].serial_number == "SN1"
        assert certs[0].pkcs11_id == b"\x01\x02"
        assert certs[0].days_until_expiry == 100
        assert certs[0].is_expiring_soon is False
        assert certs[0].can_sign is True
        assert certs[1].display_name == "Bob"
        assert certs[1].pkcs11_id == b"\x03\x04"
        assert certs[1].days_until_expiry == 10
        assert certs[1].is_expiring_soon is True
        assert certs[1].can_sign is False

    def test_real_mode_default_handler_without_nss_path(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[object] = []
        instances: list[object] = []

        class FakeSelector:
            def __init__(self, handler: object) -> None:
                self.handler = handler

            def get_valid_certificates(self) -> list[ValidCertificate]:
                return [_valid_cert()]

        monkeypatch.setattr(services, "NSSHandler", _fake_handler_class(events, instances))
        monkeypatch.setattr(services, "CertificateSelector", FakeSelector)

        certs = services.load_certificates(dry_run=False, pin="1234")

        assert len(certs) == 1
        assert instances[0].args == ()  # type: ignore[attr-defined]
        assert instances[0].kwargs == {}  # type: ignore[attr-defined]
        assert events == ["init", "initialize", "connect_token", "authenticate:1234", "close"]

    @pytest.mark.parametrize("pin", [None, ""])
    def test_real_mode_missing_pin_raises_without_touching_handler(
        self,
        pin: str | None,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[object] = []
        instances: list[object] = []
        selector_constructed: list[object] = []

        class ExplodingSelector:
            def __init__(self, handler: object) -> None:
                selector_constructed.append(handler)

        monkeypatch.setattr(services, "NSSHandler", _fake_handler_class(events, instances))
        monkeypatch.setattr(services, "CertificateSelector", ExplodingSelector)

        with pytest.raises(TokenAuthenticationError, match="PIN is required"):
            services.load_certificates(dry_run=False, pin=pin)

        assert instances == []
        assert events == []
        assert selector_constructed == []

    def test_real_mode_authenticate_failure_closes_handler(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[object] = []
        instances: list[object] = []
        selector_constructed: list[object] = []

        class ExplodingSelector:
            def __init__(self, handler: object) -> None:
                selector_constructed.append(handler)

        monkeypatch.setattr(
            services,
            "NSSHandler",
            _fake_handler_class(
                events,
                instances,
                fail_stage="authenticate",
                error=TokenAuthenticationError("Wrong PIN"),
            ),
        )
        monkeypatch.setattr(services, "CertificateSelector", ExplodingSelector)

        with pytest.raises(TokenAuthenticationError, match="Wrong PIN"):
            services.load_certificates(dry_run=False, pin="9999")

        assert events == ["init", "initialize", "connect_token", "authenticate:9999", "close"]
        assert selector_constructed == []

    def test_real_mode_selector_failure_closes_handler(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[object] = []
        instances: list[object] = []

        class FailingSelector:
            def __init__(self, handler: object) -> None:
                self.handler = handler

            def get_valid_certificates(self) -> list[ValidCertificate]:
                raise CertificateNotFoundError("No valid certificates for signing")

        monkeypatch.setattr(services, "NSSHandler", _fake_handler_class(events, instances))
        monkeypatch.setattr(services, "CertificateSelector", FailingSelector)

        with pytest.raises(CertificateNotFoundError, match="No valid certificates"):
            services.load_certificates(dry_run=False, pin="1234")

        assert events == ["init", "initialize", "connect_token", "authenticate:1234", "close"]

    def test_real_mode_close_error_is_swallowed(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[object] = []
        instances: list[object] = []

        class FakeSelector:
            def __init__(self, handler: object) -> None:
                self.handler = handler

            def get_valid_certificates(self) -> list[ValidCertificate]:
                return [_valid_cert()]

        monkeypatch.setattr(
            services,
            "NSSHandler",
            _fake_handler_class(
                events,
                instances,
                close_error=RuntimeError("close failed"),
            ),
        )
        monkeypatch.setattr(services, "CertificateSelector", FakeSelector)

        certs = services.load_certificates(dry_run=False, pin="1234")

        assert len(certs) == 1
        assert events[-1] == "close"


# ---------------------------------------------------------------------------
# 4. sign_files dry-run
# ---------------------------------------------------------------------------


class TestSignFilesDryRun:
    def test_normalizes_outcome_and_progress(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / ".nss"),
        )
        p1 = _make_pdf(tmp_path / "first.pdf")
        p2 = _make_pdf(tmp_path / "second.pdf")
        progress: list[ProgressInfo] = []
        request = SignRequest(
            files=[p1, p2],
            dry_run=True,
            appearance=SignatureAppearance(visible=False),
            template="",
            simulation_delay=0.0,
        )

        outcome = services.sign_files(request, progress_callback=progress.append)

        assert isinstance(outcome, SignOutcome)
        assert outcome.total == 2
        assert outcome.successful == 2
        assert outcome.failed == 0
        assert outcome.dry_run is True
        assert outcome.cancelled is False
        assert outcome.all_successful is True
        assert len(outcome.results) == 2
        assert [result.input_path for result in outcome.results] == [p1, p2]
        for source, result in zip([p1, p2], outcome.results, strict=True):
            assert isinstance(result, SignFileResult)
            assert result.success is True
            assert result.output_path == source.with_name(f"{source.stem}_signed.pdf")
            assert result.output_path is not None
            assert result.output_path.exists()
            assert result.output_path.name.endswith("_signed.pdf")
            assert result.error is None
            assert result.signed_at is not None
            assert result.signed_at.tzinfo is not None
            assert _pdf_page_count(result.output_path) == 1

        assert progress
        assert all(isinstance(info, ProgressInfo) for info in progress)
        assert all(info.total == 2 for info in progress)
        percentages = [info.percentage for info in progress]
        assert 50.0 in percentages
        assert percentages[-1] == pytest.approx(100.0)
        assert percentages == sorted(percentages)

        by_file = {info.current_file: info for info in progress if info.current_file}
        assert set(by_file) == {"first.pdf", "second.pdf"}
        assert all("/" not in name for name in by_file)
        assert by_file["first.pdf"].current_path == p1
        assert by_file["second.pdf"].current_path == p2

    def test_empty_file_list_returns_empty_outcome(self) -> None:
        outcome = services.sign_files(SignRequest(files=[], dry_run=True))

        assert outcome.total == 0
        assert outcome.successful == 0
        assert outcome.failed == 0
        assert outcome.results == []
        assert outcome.dry_run is True
        assert outcome.cancelled is False
        assert outcome.all_successful is True

    def test_cancellation_inside_progress_callback(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / ".nss"),
        )
        pdf = _make_pdf(tmp_path / "cancel.pdf")
        cancel_event = threading.Event()
        seen: list[ProgressInfo] = []

        def callback(info: ProgressInfo) -> None:
            seen.append(info)
            cancel_event.set()

        outcome = services.sign_files(
            SignRequest(
                files=[pdf],
                dry_run=True,
                appearance=SignatureAppearance(visible=False),
                template="",
                simulation_delay=0.0,
            ),
            progress_callback=callback,
            cancel_event=cancel_event,
        )

        assert outcome.cancelled is True
        assert outcome.dry_run is True
        assert outcome.total == 1
        assert outcome.successful == 0
        assert outcome.results == []
        assert outcome.all_successful is False
        assert seen
        assert all(isinstance(info, ProgressInfo) for info in seen)
        assert not pdf.with_name("cancel_signed.pdf").exists()

    def test_visible_signature_on_last_page(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / ".nss"),
        )
        pdf = _make_pdf(tmp_path / "visible.pdf", pages=2)
        progress: list[ProgressInfo] = []
        request = SignRequest(
            files=[pdf],
            dry_run=True,
            appearance=SignatureAppearance(visible=True, page="last"),
            template="",
            simulation_delay=0.0,
        )

        outcome = services.sign_files(request, progress_callback=progress.append)

        assert outcome.all_successful is True
        result = outcome.results[0]
        assert result.output_path is not None
        assert result.output_path.exists()
        assert result.output_path.name.endswith("_signed.pdf")
        assert _pdf_page_count(result.output_path) == 2
        assert result.output_path.read_bytes() != pdf.read_bytes()
        assert progress

    def test_output_conflict_detection_and_overwrite_forwarding(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from pdfsigner.config.settings import Settings

        nss_dir = tmp_path / ".nss"
        nss_dir.mkdir()
        settings = Settings(
            nss_db_path=nss_dir,
            dry_run=True,
            recent_files_enabled=False,
            pin_cache_enabled=False,
            system_notifications_enabled=False,
            log_level="WARNING",
        )
        monkeypatch.setattr("pdfsigner.config.settings._settings", settings)
        monkeypatch.setattr(services, "get_settings", lambda: _fake_settings(nss_dir))
        pdf = _make_pdf(tmp_path / "conflict.pdf")
        existing = tmp_path / "conflict_signed.pdf"
        existing.write_bytes(b"previous output")

        assert services.find_output_conflicts([pdf]) == [existing]
        assert services.find_output_conflicts([_make_pdf(tmp_path / "clean.pdf")]) == []

        outcome = services.sign_files(
            SignRequest(
                files=[pdf],
                dry_run=True,
                appearance=SignatureAppearance(visible=False),
                template="",
                simulation_delay=0.0,
            )
        )
        assert outcome.all_successful is True
        assert outcome.results[0].output_path == tmp_path / "conflict_signed (2).pdf"
        assert existing.read_bytes() == b"previous output"

        outcome_overwrite = services.sign_files(
            SignRequest(
                files=[pdf],
                dry_run=True,
                overwrite=True,
                appearance=SignatureAppearance(visible=False),
                template="",
                simulation_delay=0.0,
            )
        )
        assert outcome_overwrite.all_successful is True
        assert outcome_overwrite.results[0].output_path == existing
        assert existing.read_bytes() != b"previous output"

    def test_failure_is_normalized(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / ".nss"),
        )
        missing = tmp_path / "missing.pdf"

        outcome = services.sign_files(
            SignRequest(
                files=[missing],
                dry_run=True,
                appearance=SignatureAppearance(visible=False),
                template="",
                simulation_delay=0.0,
            )
        )

        assert outcome.total == 1
        assert outcome.successful == 0
        assert outcome.failed == 1
        assert outcome.all_successful is False
        assert len(outcome.results) == 1
        result = outcome.results[0]
        assert result.success is False
        assert result.input_path == missing
        assert result.output_path is None
        assert result.error
        assert outcome.failed_files == [result]


# ---------------------------------------------------------------------------
# 5. sign_files real mode (mocked core)
# ---------------------------------------------------------------------------


class TestSignFilesReal:
    def test_real_mode_order_arguments_and_progress_normalization(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[object] = []
        handler_instances: list[object] = []
        captured: dict[str, object] = {}
        p1 = _make_pdf(tmp_path / "one.pdf")
        p2 = _make_pdf(tmp_path / "two.pdf")
        files = [p1, p2]
        output1 = p1.with_name("one_signed.pdf")
        signed_at = datetime.now(UTC)
        raw_results = [
            SigningResult(
                success=True,
                input_path=p1,
                output_path=output1,
                signed_at=signed_at,
                warnings=["LTV skipped"],
            ),
            SigningResult(
                success=False,
                input_path=p2,
                output_path=None,
                error="bad pdf",
            ),
        ]
        batch_result = BatchResult(
            total=2,
            successful=1,
            failed=1,
            results=raw_results,
        )

        class FakeBatchManager:
            def __init__(self, handler: object, *args: object, **kwargs: object) -> None:
                captured["handler"] = handler
                events.append("batch_manager")

            def sign_batch(self, **kwargs: object) -> BatchResult:
                events.append("sign_batch")
                captured["kwargs"] = kwargs
                callback = kwargs["progress_callback"]
                assert callable(callback)
                callback(BatchProgress(total=2, completed=0, failed=0, current_file=p1.name))
                callback(BatchProgress(total=2, completed=1, failed=1, current_file=None))
                return batch_result

        monkeypatch.setattr(
            services,
            "NSSHandler",
            _fake_handler_class(events, handler_instances),
        )
        monkeypatch.setattr(services, "BatchManager", FakeBatchManager)
        default_nss = tmp_path / "default.nss"
        custom_nss = tmp_path / "custom.nss"
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(default_nss),
        )
        appearance = SignatureAppearance(visible=False)
        request = SignRequest(
            files=files,
            pin="4321",
            dry_run=False,
            appearance=appearance,
            template="template-a",
            reason="I approve",
            location="Buenos Aires",
            contact_info="signer@example.com",
            cert_id=b"cert-01",
            nss_db_path=custom_nss,
        )
        progress: list[ProgressInfo] = []

        outcome = services.sign_files(request, progress_callback=progress.append)

        assert events == [
            "init",
            "initialize",
            "connect_token",
            "authenticate:4321",
            "batch_manager",
            "sign_batch",
            "close",
        ]
        assert handler_instances[0].kwargs == {"nss_db_path": custom_nss}  # type: ignore[attr-defined]
        assert captured["handler"] is handler_instances[0]
        kwargs = captured["kwargs"]
        assert isinstance(kwargs, dict)
        assert set(kwargs) == {
            "pdf_files",
            "appearance",
            "cert_id",
            "progress_callback",
            "template_override",
            "reason",
            "location",
            "contact_info",
            "field_name",
            "passwords",
            "overwrite",
        }
        assert kwargs["field_name"] is None
        assert kwargs["passwords"] == {}
        assert kwargs["pdf_files"] == files
        assert kwargs["appearance"] is appearance
        assert kwargs["cert_id"] == b"cert-01"
        assert kwargs["template_override"] == "template-a"
        assert kwargs["reason"] == "I approve"
        assert kwargs["location"] == "Buenos Aires"
        assert kwargs["contact_info"] == "signer@example.com"
        assert kwargs["overwrite"] is False
        assert callable(kwargs["progress_callback"])

        assert outcome.total == 2
        assert outcome.successful == 1
        assert outcome.failed == 1
        assert outcome.dry_run is False
        assert outcome.cancelled is False
        assert outcome.all_successful is False
        assert outcome.failed_files == [outcome.results[1]]
        first_result, second_result = outcome.results
        assert first_result.success is True
        assert first_result.input_path == p1
        assert first_result.output_path == output1
        assert first_result.error is None
        assert first_result.signed_at == signed_at
        assert first_result.warnings == ["LTV skipped"]
        assert second_result.success is False
        assert second_result.input_path == p2
        assert second_result.output_path is None
        assert second_result.error == "bad pdf"

        assert len(progress) == 2
        assert all(isinstance(info, ProgressInfo) for info in progress)
        first, final = progress
        assert first.total == 2
        assert first.current_file == "one.pdf"
        assert first.current_path == p1
        assert first.status == "processing"
        assert first.completed == 0
        assert first.failed == 0
        assert first.percentage == 0.0
        assert final.total == 2
        assert final.current_file is None
        assert final.current_path is None
        assert final.status == "completed"
        assert final.completed == 1
        assert final.failed == 1
        assert final.percentage == pytest.approx(100.0)

    def test_real_mode_passes_overwrite_true_to_batch_manager(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[object] = []
        handler_instances: list[object] = []
        pdf = _make_pdf(tmp_path / "overwrite.pdf")
        captured: dict[str, object] = {}

        class FakeBatchManager:
            def __init__(self, handler: object, *args: object, **kwargs: object) -> None:
                captured["handler"] = handler

            def sign_batch(self, **kwargs: object) -> BatchResult:
                captured["kwargs"] = kwargs
                return BatchResult(total=1, successful=1, failed=0, results=[])

        monkeypatch.setattr(
            services,
            "NSSHandler",
            _fake_handler_class(events, handler_instances),
        )
        monkeypatch.setattr(services, "BatchManager", FakeBatchManager)
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / "default.nss"),
        )

        services.sign_files(
            SignRequest(
                files=[pdf],
                pin="1234",
                dry_run=False,
                overwrite=True,
            )
        )

        kwargs = captured["kwargs"]
        assert isinstance(kwargs, dict)
        assert kwargs["overwrite"] is True

    def test_real_mode_uses_settings_nss_path_when_request_omits_it(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[object] = []
        handler_instances: list[object] = []
        default_nss = tmp_path / "default.nss"
        pdf = _make_pdf(tmp_path / "single.pdf")

        class FakeBatchManager:
            def __init__(self, handler: object, *args: object, **kwargs: object) -> None:
                self.handler = handler

            def sign_batch(self, **kwargs: object) -> BatchResult:
                return BatchResult(total=1, successful=0, failed=0, results=[])

        monkeypatch.setattr(
            services,
            "NSSHandler",
            _fake_handler_class(events, handler_instances),
        )
        monkeypatch.setattr(services, "BatchManager", FakeBatchManager)
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(default_nss),
        )

        outcome = services.sign_files(SignRequest(files=[pdf], pin="1234", dry_run=False))

        assert outcome.total == 1
        assert handler_instances[0].kwargs == {"nss_db_path": default_nss}  # type: ignore[attr-defined]
        assert events[-1] == "close"

    def test_real_mode_authenticate_failure_closes_handler_and_reraises(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[object] = []
        handler_instances: list[object] = []
        batch_constructors: list[object] = []
        pdf = _make_pdf(tmp_path / "auth.pdf")
        error = TokenAuthenticationError("Incorrect PIN")

        class FakeBatchManager:
            def __init__(self, handler: object, *args: object, **kwargs: object) -> None:
                batch_constructors.append(handler)

        monkeypatch.setattr(
            services,
            "NSSHandler",
            _fake_handler_class(
                events,
                handler_instances,
                fail_stage="authenticate",
                error=error,
            ),
        )
        monkeypatch.setattr(services, "BatchManager", FakeBatchManager)
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / "default.nss"),
        )

        with pytest.raises(TokenAuthenticationError, match="Incorrect PIN") as excinfo:
            services.sign_files(SignRequest(files=[pdf], pin="0000", dry_run=False))

        assert excinfo.value is error
        assert events == [
            "init",
            "initialize",
            "connect_token",
            "authenticate:0000",
            "close",
        ]
        assert batch_constructors == []

    def test_real_mode_batch_failure_closes_handler_and_reraises(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        events: list[object] = []
        handler_instances: list[object] = []
        pdf = _make_pdf(tmp_path / "batch.pdf")
        error = RuntimeError("batch exploded")

        class FakeBatchManager:
            def __init__(self, handler: object, *args: object, **kwargs: object) -> None:
                events.append("batch_manager")

            def sign_batch(self, **kwargs: object) -> BatchResult:
                events.append("sign_batch")
                raise error

        monkeypatch.setattr(
            services,
            "NSSHandler",
            _fake_handler_class(events, handler_instances),
        )
        monkeypatch.setattr(services, "BatchManager", FakeBatchManager)
        monkeypatch.setattr(
            services,
            "get_settings",
            lambda: _fake_settings(tmp_path / "default.nss"),
        )

        with pytest.raises(RuntimeError, match="batch exploded") as excinfo:
            services.sign_files(SignRequest(files=[pdf], pin="1234", dry_run=False))

        assert excinfo.value is error
        assert events[-1] == "close"
        assert events == [
            "init",
            "initialize",
            "connect_token",
            "authenticate:1234",
            "batch_manager",
            "sign_batch",
            "close",
        ]


# ---------------------------------------------------------------------------
# 6. validate_files
# ---------------------------------------------------------------------------


class TestValidateFiles:
    def test_returns_results_and_calls_callback_per_file(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        p1 = _make_pdf(tmp_path / "v1.pdf")
        p2 = _make_pdf(tmp_path / "v2.pdf")
        synthetic: list[ValidationResult] = []

        class FakeValidator:
            instances: list[FakeValidator] = []

            def __init__(self) -> None:
                self.validated: list[Path] = []
                FakeValidator.instances.append(self)

            def validate(self, pdf_path: Path, password: str | None = None) -> ValidationResult:
                self.validated.append(pdf_path)
                result = ValidationResult(
                    file_path=pdf_path,
                    is_signed=True,
                    signature_count=1,
                    all_valid=True,
                    signatures=[],
                )
                synthetic.append(result)
                return result

        monkeypatch.setattr(services, "PDFValidator", FakeValidator)
        callbacks: list[ValidationResult] = []

        results = services.validate_files([p1, p2], result_callback=callbacks.append)

        assert len(FakeValidator.instances) == 1
        assert FakeValidator.instances[0].validated == [p1, p2]
        assert results == synthetic
        assert len(results) == 2
        assert all(isinstance(result, ValidationResult) for result in results)
        assert callbacks == synthetic

    def test_forwards_normalized_passwords_to_validator(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        pdf = _make_pdf(tmp_path / "locked.pdf")
        captured: list[tuple[Path, str | None]] = []

        class FakeValidator:
            def __init__(self) -> None:
                pass

            def validate(self, pdf_path: Path, password: str | None = None) -> ValidationResult:
                captured.append((pdf_path, password))
                return ValidationResult(
                    file_path=pdf_path,
                    is_signed=False,
                    signature_count=0,
                    all_valid=True,
                    signatures=[],
                    encrypted=True,
                )

        monkeypatch.setattr(services, "PDFValidator", FakeValidator)
        results = services.validate_files([pdf], passwords={pdf: "pdf-secret"})

        assert captured == [(pdf, "pdf-secret")]
        assert results[0].encrypted is True
        assert "pdf-secret" not in repr(results)

    def test_exception_falls_back_to_error_result(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        p1 = _make_pdf(tmp_path / "bad.pdf")
        p2 = _make_pdf(tmp_path / "good.pdf")
        ok_result = ValidationResult(
            file_path=p2,
            is_signed=False,
            signature_count=0,
            all_valid=True,
            signatures=[],
        )

        class FailingValidator:
            def __init__(self) -> None:
                self.calls: list[Path] = []

            def validate(self, pdf_path: Path, password: str | None = None) -> ValidationResult:
                self.calls.append(pdf_path)
                if pdf_path == p1:
                    raise RuntimeError("validator exploded")
                return ok_result

        monkeypatch.setattr(services, "PDFValidator", FailingValidator)
        callbacks: list[ValidationResult] = []

        results = services.validate_files([p1, p2], result_callback=callbacks.append)

        assert len(results) == 2
        error_result = results[0]
        assert isinstance(error_result, ValidationResult)
        assert error_result.file_path == p1
        assert error_result.is_signed is False
        assert error_result.signature_count == 0
        assert error_result.all_valid is False
        assert error_result.signatures == []
        assert error_result.error == "validator exploded"
        assert error_result.error_code == "validation_error"
        assert results[1] is ok_result
        assert callbacks == results

    def test_empty_file_list(self, monkeypatch: pytest.MonkeyPatch) -> None:
        constructed: list[object] = []

        class FakeValidator:
            def __init__(self) -> None:
                constructed.append(self)

        monkeypatch.setattr(services, "PDFValidator", FakeValidator)
        assert services.validate_files([]) == []
        assert len(constructed) == 1


# ---------------------------------------------------------------------------
# 7. Workers
# ---------------------------------------------------------------------------


class TestWorkers:
    def test_list_certificates_worker_success_emits_finished(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        captured: dict[str, object] = {}
        expected = ["cert-a", "cert-b"]

        def fake_load_certificates(**kwargs: object) -> list[str]:
            captured.update(kwargs)
            return expected

        monkeypatch.setattr(workers, "load_certificates", fake_load_certificates)
        nss_path = Path("test-nss-db")
        worker = workers.ListCertificatesWorker(
            dry_run=False,
            pin="1234",
            nss_db_path=nss_path,
        )
        finished = QSignalSpy(worker.finished)
        failed = QSignalSpy(worker.failed)

        worker.run()

        assert captured == {
            "dry_run": False,
            "pin": "1234",
            "nss_db_path": nss_path,
            "p12_path": None,
            "p12_password": None,
        }
        assert finished.count() == 1
        assert finished.at(0)[0] == expected
        assert failed.count() == 0

    def test_list_certificates_worker_failure_emits_friendly_message(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fake_load_certificates(**kwargs: object) -> list[str]:
            raise TokenNotFoundError("Token unplugged")

        monkeypatch.setattr(workers, "load_certificates", fake_load_certificates)
        worker = workers.ListCertificatesWorker(dry_run=False, pin="1234")
        finished = QSignalSpy(worker.finished)
        failed = QSignalSpy(worker.failed)

        worker.run()

        assert finished.count() == 0
        assert failed.count() == 1
        message = failed.at(0)[0]
        assert "Token unplugged" in message
        assert "PKCS#11" in message
        assert "token" in message.lower()

    def test_sign_worker_emits_progress_finished_and_receives_cancel_event(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        request = SignRequest(files=[Path("one.pdf")], dry_run=True, overwrite=True)
        expected_progress = ProgressInfo(
            total=1,
            completed=0,
            failed=0,
            percentage=0.0,
            status="processing",
        )
        expected_outcome = SignOutcome(total=1, successful=1, failed=0, dry_run=True)
        captured: dict[str, object] = {}

        def fake_sign_files(req: SignRequest, *, progress_callback, cancel_event):
            captured["request"] = req
            captured["progress_callback"] = progress_callback
            captured["cancel_event"] = cancel_event
            progress_callback(expected_progress)
            return expected_outcome

        monkeypatch.setattr(workers, "sign_files", fake_sign_files)
        worker = workers.SignWorker(request)
        progress = QSignalSpy(worker.progress)
        finished = QSignalSpy(worker.finished)
        failed = QSignalSpy(worker.failed)
        worker.cancel()

        worker.run()

        assert captured["request"] is request
        assert captured["request"].overwrite is True
        assert isinstance(captured["cancel_event"], threading.Event)
        assert captured["cancel_event"].is_set() is True
        assert progress.count() == 1
        assert progress.at(0)[0] == expected_progress
        assert finished.count() == 1
        assert finished.at(0)[0] == expected_outcome
        assert failed.count() == 0

    def test_sign_worker_failure_emits_failed(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fake_sign_files(req: SignRequest, *, progress_callback, cancel_event):
            raise TokenAuthenticationError("Wrong PIN")

        monkeypatch.setattr(workers, "sign_files", fake_sign_files)
        worker = workers.SignWorker(SignRequest(files=[Path("a.pdf")], dry_run=False))
        finished = QSignalSpy(worker.finished)
        failed = QSignalSpy(worker.failed)

        worker.run()

        assert finished.count() == 0
        assert failed.count() == 1
        assert failed.at(0)[0] == "Wrong PIN"

    def test_validate_worker_emits_each_result_and_finished(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        files = [Path("a.pdf"), Path("b.pdf")]
        results = [
            ValidationResult(
                file_path=files[0],
                is_signed=False,
                signature_count=0,
                all_valid=True,
                signatures=[],
            ),
            ValidationResult(
                file_path=files[1],
                is_signed=True,
                signature_count=1,
                all_valid=True,
                signatures=[],
            ),
        ]
        captured: dict[str, object] = {}

        def fake_validate_files(files_arg, *, passwords=None, result_callback):
            captured["files"] = files_arg
            captured["passwords"] = passwords
            captured["callback"] = result_callback
            for result in results:
                result_callback(result)
            return results

        monkeypatch.setattr(workers, "validate_files", fake_validate_files)
        worker = workers.ValidateWorker(files, passwords={files[0]: "pdf-secret"})
        file_validated = QSignalSpy(worker.file_validated)
        finished = QSignalSpy(worker.finished)
        failed = QSignalSpy(worker.failed)

        worker.run()

        assert captured["files"] == files
        assert all(isinstance(path, Path) for path in captured["files"])
        assert captured["passwords"] == {files[0].resolve(): "pdf-secret"}
        assert worker._passwords == {}
        assert "pdf-secret" not in repr(worker._passwords)
        assert file_validated.count() == 2
        assert file_validated.at(0)[0] == results[0]
        assert file_validated.at(1)[0] == results[1]
        assert finished.count() == 1
        assert finished.at(0)[0] == results
        assert failed.count() == 0

    def test_validate_worker_failure_emits_failed(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fake_validate_files(files_arg, *, passwords=None, result_callback):
            raise RuntimeError("validator exploded")

        monkeypatch.setattr(workers, "validate_files", fake_validate_files)
        worker = workers.ValidateWorker([Path("a.pdf")])
        finished = QSignalSpy(worker.finished)
        failed = QSignalSpy(worker.failed)

        worker.run()

        assert finished.count() == 0
        assert failed.count() == 1
        assert failed.at(0)[0] == "validator exploded"

    def test_start_worker_runs_in_another_thread_and_cleans_registry(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        started = threading.Event()
        release = threading.Event()
        observed: dict[str, object] = {}
        expected = ["cert-a"]

        def fake_load_certificates(**kwargs: object) -> list[str]:
            observed["ident"] = threading.get_ident()
            observed["kwargs"] = kwargs
            started.set()
            assert release.wait(5.0)
            return expected

        monkeypatch.setattr(workers, "load_certificates", fake_load_certificates)
        parent = QObject()
        registry: set[QThread] = set()
        results: list[object] = []
        failures: list[object] = []
        worker = workers.ListCertificatesWorker(dry_run=True)
        worker.finished.connect(results.append)
        worker.failed.connect(failures.append)

        thread = workers.start_worker(worker, parent, registry)
        try:
            assert isinstance(thread, QThread)
            assert thread.parent() is parent
            assert started.wait(5.0), "worker never started"
            assert thread in registry
            assert thread.isRunning()
            assert observed["ident"] != threading.get_ident()
            release.set()
            assert _pump_until(lambda: not registry and bool(results)), (
                "worker did not finish / clean registry"
            )
        finally:
            release.set()
            _pump_until(lambda: not registry, timeout=3.0)

        assert results == [expected]
        assert failures == []

    def test_start_worker_failure_emits_failed_and_cleans_registry(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        def fake_load_certificates(**kwargs: object) -> list[str]:
            raise TokenNotFoundError("Missing token")

        monkeypatch.setattr(workers, "load_certificates", fake_load_certificates)
        parent = QObject()
        registry: set[QThread] = set()
        failures: list[str] = []
        worker = workers.ListCertificatesWorker(dry_run=False)
        worker.failed.connect(failures.append)

        workers.start_worker(worker, parent, registry)

        assert _pump_until(lambda: not registry and bool(failures)), (
            "failed worker did not finish / clean registry"
        )
        assert len(failures) == 1
        assert "Missing token" in failures[0]
        assert "PKCS#11" in failures[0]


# ---------------------------------------------------------------------------
# 8. settings_store
# ---------------------------------------------------------------------------


class TestSettingsStore:
    def test_format_toml_value_scalars_and_strings(self) -> None:
        assert settings_store.format_toml_value(True) == "true"
        assert settings_store.format_toml_value(False) == "false"
        assert settings_store.format_toml_value(42) == "42"
        assert settings_store.format_toml_value(-7) == "-7"
        assert settings_store.format_toml_value(1.5) == "1.5"
        assert settings_store.format_toml_value("plain") == '"plain"'
        assert settings_store.format_toml_value('say "hi"\nnext') == r'"say \"hi\"\nnext"'
        assert settings_store.format_toml_value("ñandú") == '"ñandú"'

    def test_format_toml_value_path_list_and_secret(self) -> None:
        assert (
            settings_store.format_toml_value(Path("some dir/my file.toml"))
            == '"some dir/my file.toml"'
        )
        assert settings_store.format_toml_value(["a", "b"]) == '["a", "b"]'
        assert settings_store.format_toml_value(("x", "y")) == '["x", "y"]'
        assert settings_store.format_toml_value(SecretStr("s3cr3t")) == '"s3cr3t"'
        assert settings_store.format_toml_value(SecretStr('a"b\nc')) == r'"a\"b\nc"'

    @pytest.mark.parametrize(
        ("value", "expected"),
        [
            (True, True),
            (False, False),
            (42, 42),
            (1.5, 1.5),
            ('say "hi"\nnext', 'say "hi"\nnext'),
            ("ñandú", "ñandú"),
            (["a", "b"], ["a", "b"]),
            ("s3cr3t", "s3cr3t"),
        ],
    )
    def test_formatted_values_round_trip_through_tomllib(
        self,
        value: object,
        expected: object,
    ) -> None:
        parsed = tomllib.loads(f"key = {settings_store.format_toml_value(value)}")
        assert parsed["key"] == expected

    def test_update_config_file_creates_parent_dirs_and_file(self, tmp_path: Path) -> None:
        config_path = tmp_path / "nested" / "dir" / "config.toml"

        returned = settings_store.update_config_file(
            {
                "dry_run": True,
                "output_suffix": "_signed",
                "recent_files_limit": 12,
            },
            config_path,
        )

        assert returned == config_path
        assert config_path.is_file()
        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
        assert data == {
            "dry_run": True,
            "output_suffix": "_signed",
            "recent_files_limit": 12,
        }

    def test_update_config_file_preserves_comments_and_unrelated_keys(self, tmp_path: Path) -> None:
        config_path = tmp_path / "config.toml"
        config_path.write_text(
            "\n".join(
                [
                    "# PDFSigner config header",
                    "dry_run = false",
                    "# keep this comment",
                    'tsa_url = "https://old.example"',
                    'remove_me = "bye"',
                    "tight=true",
                    'unrelated = ["a", "b"]',
                ]
            )
            + "\n",
            encoding="utf-8",
        )

        settings_store.update_config_file(
            {
                "dry_run": True,
                "tsa_url": "https://new.example",
                "tight": False,
                "remove_me": None,
                "recent_files_limit": 7,
            },
            config_path,
        )

        text = config_path.read_text(encoding="utf-8")
        assert "# PDFSigner config header" in text
        assert "# keep this comment" in text
        assert 'unrelated = ["a", "b"]' in text
        assert text.count("dry_run") == 1
        data = tomllib.loads(text)
        assert data["dry_run"] is True
        assert data["tsa_url"] == "https://new.example"
        assert data["tight"] is False
        assert data["recent_files_limit"] == 7
        assert data["unrelated"] == ["a", "b"]
        assert "remove_me" not in data
        assert "dry_run = true" in text
        assert "tight = false" in text

    def test_update_config_file_keeps_new_root_keys_out_of_tables(self, tmp_path: Path) -> None:
        config_path = tmp_path / "config.toml"
        config_path.write_text(
            "# comment\n[unrelated]\nkey = 1\n",
            encoding="utf-8",
        )

        settings_store.update_config_file({"theme": "dark"}, config_path)

        data = tomllib.loads(config_path.read_text(encoding="utf-8"))
        assert data["theme"] == "dark"
        assert data["unrelated"] == {"key": 1}
        assert "theme" not in data["unrelated"]

    def test_save_settings_writes_then_returns_reloaded_sentinel(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        config_path = tmp_path / "config.toml"
        sentinel = object()
        reload_snapshots: list[dict[str, object]] = []

        def fake_reload_settings() -> object:
            reload_snapshots.append(tomllib.loads(config_path.read_text(encoding="utf-8")))
            return sentinel

        monkeypatch.setattr(settings_store, "reload_settings", fake_reload_settings)

        result = settings_store.save_settings(
            {"theme": "dark", "recent_files_enabled": False},
            config_path,
        )

        assert result is sentinel
        assert reload_snapshots == [{"theme": "dark", "recent_files_enabled": False}]


# ---------------------------------------------------------------------------
# 9. recent_files
# ---------------------------------------------------------------------------


class TestRecentFilesStore:
    def test_default_recent_store_path(self) -> None:
        assert recent_files.default_recent_store_path() == (
            Path.home() / ".config" / "pdfsigner" / "recent_files.json"
        )

    def test_add_dedupe_limit_order_timezone_and_persistence(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        settings = SimpleNamespace(recent_files_enabled=True, recent_files_limit=3)
        monkeypatch.setattr(recent_files, "get_settings", lambda: settings)
        files = [tmp_path / f"file{i}.pdf" for i in range(4)]
        for file_path in files:
            file_path.write_bytes(b"%PDF-1.4\n")
        store_path = tmp_path / "recent.json"
        store = recent_files.RecentFilesStore(path=store_path)

        for file_path in files:
            store.add_file(file_path)

        resolved = [path.resolve() for path in files]
        entries = store.get_recent()
        assert [entry.path for entry in entries] == [resolved[3], resolved[2], resolved[1]]
        for entry in entries:
            assert entry.display_name == entry.path.name
            assert entry.added_time.tzinfo is not None
            assert entry.added_time.utcoffset() == timedelta(0)
            assert entry.exists is True
        assert entries[0].added_time >= entries[1].added_time >= entries[2].added_time

        store.add_file(files[1])
        entries = store.get_recent()
        assert [entry.path for entry in entries] == [resolved[1], resolved[3], resolved[2]]
        assert len({entry.path for entry in entries}) == 3
        assert entries[0].added_time >= entries[1].added_time >= entries[2].added_time

        store.add_file(tmp_path / "missing.pdf")
        assert [entry.path for entry in store.get_recent()] == [
            resolved[1],
            resolved[3],
            resolved[2],
        ]

        reloaded = recent_files.RecentFilesStore(path=store_path)
        entries = reloaded.get_recent()
        assert [entry.path for entry in entries] == [resolved[1], resolved[3], resolved[2]]
        assert all(entry.added_time.utcoffset() == timedelta(0) for entry in entries)
        assert all(entry.exists is True for entry in entries)

    def test_disabled_returns_empty_and_does_not_add(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        settings = SimpleNamespace(recent_files_enabled=False, recent_files_limit=3)
        monkeypatch.setattr(recent_files, "get_settings", lambda: settings)
        pdf = tmp_path / "doc.pdf"
        pdf.write_bytes(b"%PDF-1.4\n")
        store_path = tmp_path / "recent.json"
        store = recent_files.RecentFilesStore(path=store_path)

        store.add_file(pdf)

        assert store.get_recent() == []
        assert not store_path.exists()
        settings.recent_files_enabled = True
        assert store.get_recent() == []

    def test_clear_skips_missing_and_directories(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        settings = SimpleNamespace(recent_files_enabled=True, recent_files_limit=5)
        monkeypatch.setattr(recent_files, "get_settings", lambda: settings)
        pdf = tmp_path / "doc.pdf"
        pdf.write_bytes(b"%PDF-1.4\n")
        folder = tmp_path / "folder"
        folder.mkdir()
        store_path = tmp_path / "recent.json"
        store = recent_files.RecentFilesStore(path=store_path)

        store.add_file(pdf)
        store.add_file(folder)
        store.add_file(tmp_path / "missing.pdf")
        assert [entry.path for entry in store.get_recent()] == [pdf.resolve()]

        store.clear()
        assert store.get_recent() == []
        assert recent_files.RecentFilesStore(path=store_path).get_recent() == []

        store.add_file(tmp_path / "missing.pdf")
        store.add_file(folder)
        store.add_file(pdf)
        assert [entry.path for entry in store.get_recent()] == [pdf.resolve()]

    def test_load_skips_malformed_entries_and_normalizes_times(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        settings = SimpleNamespace(recent_files_enabled=True, recent_files_limit=5)
        monkeypatch.setattr(recent_files, "get_settings", lambda: settings)
        f0 = tmp_path / "zero.pdf"
        f1 = tmp_path / "one.pdf"
        f2 = tmp_path / "two.pdf"
        for file_path in (f0, f1, f2):
            file_path.write_bytes(b"%PDF-1.4\n")
        store_path = tmp_path / "recent.json"
        store_path.write_text(
            json.dumps(
                [
                    "not-a-dict",
                    {"path": ""},
                    {"path": str(f0), "display_name": "Zero", "added_time": "not-a-date"},
                    {
                        "path": str(f1),
                        "display_name": "",
                        "added_time": "2026-01-02T03:04:05",
                    },
                    {"path": str(f2)},
                ]
            ),
            encoding="utf-8",
        )

        entries = recent_files.RecentFilesStore(path=store_path).get_recent()

        assert [entry.path for entry in entries] == [f0, f1, f2]
        assert entries[0].display_name == "Zero"
        assert entries[0].added_time.tzinfo is not None
        assert entries[1].display_name == f1.name
        assert entries[1].added_time == datetime(2026, 1, 2, 3, 4, 5, tzinfo=UTC)
        assert entries[2].display_name == f2.name
        assert entries[2].added_time.tzinfo is not None

    def test_constructor_limit_is_honored(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        settings = SimpleNamespace(recent_files_enabled=True, recent_files_limit=10)
        monkeypatch.setattr(recent_files, "get_settings", lambda: settings)
        store = recent_files.RecentFilesStore(path=tmp_path / "recent.json", limit=1)
        for index in range(3):
            pdf = tmp_path / f"limit{index}.pdf"
            pdf.write_bytes(b"%PDF-1.4\n")
            store.add_file(pdf)

        assert len(store.get_recent()) == 1


# ---------------------------------------------------------------------------
# 10. theme
# ---------------------------------------------------------------------------


class TestTheme:
    def test_resolve_theme_explicit_and_system(self, qapp: object) -> None:
        assert theme.resolve_theme("light", qapp) == "light"
        assert theme.resolve_theme("dark", qapp) == "dark"
        resolved = theme.resolve_theme("system", qapp)
        assert resolved in {"light", "dark"}
        expected = (
            "dark"
            if qapp.styleHints().colorScheme() == Qt.ColorScheme.Dark  # type: ignore[attr-defined]
            else "light"
        )
        assert resolved == expected

    def test_build_palette_roles_differ_and_are_valid(self) -> None:
        light = theme.build_palette("light")
        dark = theme.build_palette("dark")
        roles = [
            QPalette.ColorRole.Window,
            QPalette.ColorRole.WindowText,
            QPalette.ColorRole.Base,
            QPalette.ColorRole.AlternateBase,
            QPalette.ColorRole.Text,
            QPalette.ColorRole.Button,
            QPalette.ColorRole.ButtonText,
            QPalette.ColorRole.Highlight,
            QPalette.ColorRole.HighlightedText,
            QPalette.ColorRole.Link,
            QPalette.ColorRole.PlaceholderText,
        ]
        for role in roles:
            light_color = light.color(role)
            dark_color = dark.color(role)
            assert light_color.isValid()
            assert dark_color.isValid()
            assert light_color.rgba() != dark_color.rgba()
        assert (
            light.color(QPalette.ColorRole.Window).name().lower()
            == theme.LIGHT_TOKENS["bg"].lower()
        )
        assert (
            dark.color(QPalette.ColorRole.Window).name().lower() == theme.DARK_TOKENS["bg"].lower()
        )
        disabled_text = light.color(
            QPalette.ColorGroup.Disabled,
            QPalette.ColorRole.Text,
        )
        assert disabled_text.isValid()
        assert disabled_text.name().lower() == theme.LIGHT_TOKENS["faint"].lower()

    def test_build_palette_shadow_color_is_valid(self) -> None:
        for theme_name in ("light", "dark"):
            shadow = theme.build_palette(theme_name).color(QPalette.ColorRole.Shadow)
            assert shadow.isValid(), theme_name
            assert shadow.alpha() < 255, theme_name

    def test_render_stylesheet_substitutes_all_tokens(self) -> None:
        light_css = theme.render_stylesheet("light")
        dark_css = theme.render_stylesheet("dark")
        assert light_css
        assert dark_css
        assert light_css != dark_css
        assert len(light_css) > 1000
        for tokens in (theme.LIGHT_TOKENS, theme.DARK_TOKENS):
            for key in tokens:
                assert f"${key}" not in light_css
                assert f"${key}" not in dark_css
        assert not re.search(r"\$[A-Za-z_][A-Za-z0-9_]*", light_css)
        assert not re.search(r"\$[A-Za-z_][A-Za-z0-9_]*", dark_css)
        assert theme.LIGHT_TOKENS["bg"] in light_css
        assert theme.DARK_TOKENS["bg"] in dark_css
        assert "outline: none" not in light_css.lower()
        assert ":focus" in light_css

    def test_render_stylesheet_missing_file_returns_empty(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setattr(theme, "STYLESHEET_PATH", tmp_path / "missing.qss")
        assert theme.render_stylesheet("light") == ""
        assert theme.render_stylesheet("dark") == ""

    def test_apply_theme_sets_fusion_palette_and_stylesheet(
        self,
        qapp: object,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        original_style = qapp.style().objectName() or "Fusion"  # type: ignore[attr-defined]
        original_palette = QPalette(qapp.palette())  # type: ignore[attr-defined]
        original_stylesheet = qapp.styleSheet()  # type: ignore[attr-defined]
        style_calls: list[str] = []
        real_set_style = qapp.setStyle  # type: ignore[attr-defined]

        def spy_set_style(style: str) -> object:
            style_calls.append(style)
            return real_set_style(style)

        monkeypatch.setattr(qapp, "setStyle", spy_set_style)
        try:
            resolved = theme.apply_theme(qapp, "dark")  # type: ignore[arg-type]
            assert resolved == "dark"
            assert style_calls == ["Fusion"]
            assert (
                qapp.palette().color(QPalette.ColorRole.Window).name().lower()  # type: ignore[attr-defined]
                == theme.DARK_TOKENS["bg"].lower()
            )
            assert qapp.styleSheet() == theme.render_stylesheet("dark")  # type: ignore[attr-defined]

            resolved_light = theme.apply_theme(qapp, "light")  # type: ignore[arg-type]
            assert resolved_light == "light"
            assert style_calls == ["Fusion", "Fusion"]
            assert (
                qapp.palette().color(QPalette.ColorRole.Window).name().lower()  # type: ignore[attr-defined]
                == theme.LIGHT_TOKENS["bg"].lower()
            )
            assert qapp.styleSheet() == theme.render_stylesheet("light")  # type: ignore[attr-defined]
        finally:
            qapp.setStyle(original_style)  # type: ignore[attr-defined]
            qapp.setPalette(original_palette)  # type: ignore[attr-defined]
            qapp.setStyleSheet(original_stylesheet)  # type: ignore[attr-defined]


# ---------------------------------------------------------------------------
# 11. pdf_preview
# ---------------------------------------------------------------------------


class TestPdfPreview:
    def test_get_pdf_page_count_and_determine_preview_page(
        self,
        tmp_path: Path,
    ) -> None:
        pdf = _make_pdf(tmp_path / "four.pdf", pages=4)
        assert pdf_preview.get_pdf_page_count(pdf) == 4

        cases = [
            ("last", 3),
            ("LAST", 3),
            ("first", 0),
            ("all", 0),
            ("2", 1),
            ("2-3", 1),
            ("4,2", 1),
            ("999", 3),
            ("0", 3),
            ("", 3),
            ("garbage", 3),
            (2, 2),
            (0, 0),
            (4, 3),
            (-5, 0),
        ]
        for page_spec, expected_index in cases:
            page_index, total_pages = pdf_preview.determine_preview_page(pdf, page_spec)
            assert total_pages == 4
            assert page_index == expected_index, page_spec

    def test_render_pdf_page_dimensions_stride_and_samples(self, tmp_path: Path) -> None:
        pdf = tmp_path / "sized.pdf"
        doc = fitz.open()
        try:
            page1 = doc.new_page(width=200, height=100)
            page1.insert_text((10, 20), "Page one")
            page2 = doc.new_page(width=100, height=200)
            page2.insert_text((10, 20), "Page two")
            doc.save(str(pdf))
        finally:
            doc.close()

        first = pdf_preview.render_pdf_page(pdf, 0, 100, 100)
        assert isinstance(first, pdf_preview.RenderedPage)
        assert first.page_index == 0
        assert first.display_width == pytest.approx(200.0)
        assert first.display_height == pytest.approx(100.0)
        assert first.width_px == 100
        assert first.height_px == 50
        assert first.stride >= first.width_px * 3
        assert isinstance(first.samples, bytes)
        assert len(first.samples) == first.stride * first.height_px
        assert any(first.samples)

        second = pdf_preview.render_pdf_page(pdf, 1, 100, 100)
        assert second.page_index == 1
        assert second.display_width == pytest.approx(100.0)
        assert second.display_height == pytest.approx(200.0)
        assert second.width_px == 50
        assert second.height_px == 100
        assert second.stride >= second.width_px * 3
        assert len(second.samples) == second.stride * second.height_px
        assert second.samples != first.samples

    @pytest.mark.parametrize(
        ("max_width", "max_height"),
        [(0, 100), (100, 0), (-1, 100), (100, -1)],
    )
    def test_render_pdf_page_invalid_bounds_raise_value_error(
        self,
        tmp_path: Path,
        max_width: int,
        max_height: int,
    ) -> None:
        with pytest.raises(ValueError, match="positive"):
            pdf_preview.render_pdf_page(
                tmp_path / "missing.pdf",
                0,
                max_width,
                max_height,
            )

    @pytest.mark.parametrize("page_index", [-1, 1, 99, True, 1.5])
    def test_render_pdf_page_out_of_range_kind(
        self,
        tmp_path: Path,
        page_index: object,
    ) -> None:
        pdf = _make_pdf(tmp_path / "one.pdf", pages=1)
        with pytest.raises(pdf_preview.PdfPreviewError) as excinfo:
            pdf_preview.render_pdf_page(pdf, page_index, 50, 50)  # type: ignore[arg-type]
        assert excinfo.value.kind == "out_of_range"

    def test_missing_file_is_unreadable(self, tmp_path: Path) -> None:
        missing = tmp_path / "missing.pdf"
        with pytest.raises(pdf_preview.PdfPreviewError) as excinfo:
            pdf_preview.get_pdf_page_count(missing)
        assert excinfo.value.kind == "unreadable"
        assert str(missing) in str(excinfo.value)

        with pytest.raises(pdf_preview.PdfPreviewError) as excinfo:
            pdf_preview.render_pdf_page(missing, 0, 50, 50)
        assert excinfo.value.kind == "unreadable"

    def test_corrupt_and_empty_files_are_corrupt(self, tmp_path: Path) -> None:
        corrupt = tmp_path / "corrupt.pdf"
        corrupt.write_bytes(b"this is definitely not a pdf")
        empty = tmp_path / "empty.pdf"
        empty.write_bytes(b"")
        for path in (corrupt, empty):
            with pytest.raises(pdf_preview.PdfPreviewError) as excinfo:
                pdf_preview.get_pdf_page_count(path)
            assert excinfo.value.kind == "corrupt"
        with pytest.raises(pdf_preview.PdfPreviewError) as excinfo:
            pdf_preview.render_pdf_page(corrupt, 0, 50, 50)
        assert excinfo.value.kind == "corrupt"

    def test_encrypted_pdf_is_encrypted(self, tmp_path: Path) -> None:
        encrypted = tmp_path / "encrypted.pdf"
        doc = fitz.open()
        try:
            doc.new_page(width=200, height=100)
            doc.save(
                str(encrypted),
                encryption=fitz.PDF_ENCRYPT_AES_256,
                owner_pw="owner-password",
                user_pw="user-password",
            )
        finally:
            doc.close()

        with pytest.raises(pdf_preview.PdfPreviewError) as excinfo:
            pdf_preview.get_pdf_page_count(encrypted)
        assert excinfo.value.kind == "encrypted"

        with pytest.raises(pdf_preview.PdfPreviewError) as excinfo:
            pdf_preview.render_pdf_page(encrypted, 0, 50, 50)
        assert excinfo.value.kind == "encrypted"

    def test_preview_error_defaults_message_to_kind(self) -> None:
        error = pdf_preview.PdfPreviewError("unreadable")
        assert error.kind == "unreadable"
        assert str(error) == "unreadable"


# ---------------------------------------------------------------------------
# 12. Security / dependency audit
# ---------------------------------------------------------------------------


class TestSecurityAudit:
    def test_gui_has_no_gtk_or_pyqt_imports(self) -> None:
        gui_root = Path(theme.__file__).resolve().parent
        python_files = sorted(gui_root.rglob("*.py"))
        assert python_files
        assert {path.name for path in python_files} >= {
            "__init__.py",
            "models.py",
            "services.py",
            "workers.py",
            "theme.py",
            "recent_files.py",
            "settings_store.py",
            "pdf_preview.py",
        }
        forbidden_roots = {"gi", "PyQt5", "PyQt6", "Gtk", "Gdk", "Adw"}
        offenders: list[str] = []
        for path in python_files:
            source = path.read_text(encoding="utf-8")
            tree = ast.parse(source, filename=str(path))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        if alias.name.split(".")[0] in forbidden_roots:
                            offenders.append(
                                f"{path.relative_to(gui_root)}:{node.lineno}: import {alias.name}"
                            )
                elif isinstance(node, ast.ImportFrom):
                    module = node.module or ""
                    if module.split(".")[0] in forbidden_roots:
                        offenders.append(
                            f"{path.relative_to(gui_root)}:{node.lineno}: from {module} import ..."
                        )
            if "gi.require_version" in source:
                offenders.append(f"{path.relative_to(gui_root)}: gi.require_version")

        assert offenders == []

    def test_run_gui_is_lazy_and_delegates_to_app(self, monkeypatch: pytest.MonkeyPatch) -> None:
        import pdfsigner.gui as gui_pkg

        assert gui_pkg.__all__ == ["run_gui"]
        assert callable(gui_pkg.run_gui)
        init_source = Path(gui_pkg.__file__).read_text(encoding="utf-8")
        init_tree = ast.parse(init_source)
        module_level_app_imports = [
            node
            for node in init_tree.body
            if (
                isinstance(node, ast.ImportFrom)
                and (node.module or "").startswith("pdfsigner.gui.app")
            )
            or (
                isinstance(node, ast.Import)
                and any(alias.name.startswith("pdfsigner.gui.app") for alias in node.names)
            )
        ]
        assert module_level_app_imports == []
        run_gui_defs = [
            node
            for node in init_tree.body
            if isinstance(node, ast.FunctionDef) and node.name == "run_gui"
        ]
        assert len(run_gui_defs) == 1
        lazy_imports = [
            node
            for node in ast.walk(run_gui_defs[0])
            if isinstance(node, ast.ImportFrom) and node.module == "pdfsigner.gui.app"
        ]
        assert len(lazy_imports) == 1

        fake_app_module = types.ModuleType("pdfsigner.gui.app")
        calls: list[bool] = []

        def fake_run_gui() -> int:
            calls.append(True)
            return 7

        fake_app_module.run_gui = fake_run_gui  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "pdfsigner.gui.app", fake_app_module)

        assert gui_pkg.run_gui() == 7
        assert calls == [True]
