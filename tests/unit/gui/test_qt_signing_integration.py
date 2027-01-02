"""GUI signing integration: TSA/LTA wiring, warnings and PAdES expectations."""

from __future__ import annotations

import time
from datetime import UTC, datetime
from pathlib import Path

import fitz
import pytest
import requests
from asn1crypto import keys as asn1_keys
from asn1crypto import x509 as asn1_x509
from cryptography.hazmat.primitives import serialization
from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
from pyhanko_certvalidator.registry import SimpleCertificateStore

from pdfsigner.config.settings import Settings
from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.signer.archive_ts_manager import ArchiveTimestampManager
from pdfsigner.core.signer.batch_manager import BatchResult
from pdfsigner.core.signer.lta_handler import LTAHandler
from pdfsigner.core.signer.pdf_signer import (
    PDFSigner,
    SignatureAppearance,
    SigningResult,
)
from pdfsigner.core.validator.post_sign import SignedOutputVerification
from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus
from pdfsigner.gui import services
from pdfsigner.gui.dialogs.signature_options_dialog import SignatureOptionsDialog
from pdfsigner.gui.models import (
    CertificateChoice,
    SignFileResult,
    SignOutcome,
    SignRequest,
)
from pdfsigner.gui.recent_files import RecentFilesStore
from pdfsigner.gui.widgets.job_panel import JobPanel
from tests.fixtures.test_certificates import create_basic_pkcs12, create_test_certificate

pytestmark = pytest.mark.gui


def _make_pdf(path: Path) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=200, height=100)
        page.insert_text((20, 30), "GUI signing integration test")
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _settings(tmp_path: Path, **overrides: object) -> Settings:
    values = {
        name: field_info.get_default(call_default_factory=True)
        for name, field_info in Settings.model_fields.items()
    }
    values.update(
        nss_db_path=tmp_path / ".nss",
        log_dir=tmp_path / "logs",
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
        tsa_username=None,
        tsa_password=None,
        archive_ts_tsa_urls=[],
        signature_template="",
    )
    values.update(overrides)
    return Settings(**values)


def _choice(*, cert_chain_complete: bool | None = None) -> CertificateChoice:
    return CertificateChoice(
        label="Test Signer",
        display_name="Test Signer",
        subject="CN=Test Signer,O=PDFSigner Tests",
        issuer="CN=Test CA,O=PDFSigner Tests",
        serial_number="ABC123",
        not_before="2024-01-01T00:00:00+00:00",
        not_after="2030-01-01T00:00:00+00:00",
        pkcs11_id=b"TEST-CERT-ID",
        days_until_expiry=365,
        cert_chain_complete=cert_chain_complete,
    )


@pytest.fixture(autouse=True)
def _silence_audit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
    monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)


@pytest.fixture(scope="module")
def p12_bundle(tmp_path_factory: pytest.TempPathFactory) -> tuple[Path, str]:
    directory = tmp_path_factory.mktemp("gui_signing_integration")
    return create_basic_pkcs12(directory / "signer.p12")


@pytest.fixture(scope="module")
def p12_signer(p12_bundle: tuple[Path, str]):
    path, password = p12_bundle
    return create_pkcs12_signer(path, password)


@pytest.fixture(scope="module")
def dummy_timestamper() -> DummyTimeStamper:
    key, cert = create_test_certificate()
    tsa_asn1 = asn1_x509.Certificate.load(cert.public_bytes(serialization.Encoding.DER))
    tsa_key_asn1 = asn1_keys.PrivateKeyInfo.load(
        key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return DummyTimeStamper(
        tsa_asn1,
        tsa_key_asn1,
        certs_to_embed=SimpleCertificateStore.from_certs([tsa_asn1]),
        fixed_dt=datetime.now(UTC),
    )


def _patch_signing_settings(monkeypatch: pytest.MonkeyPatch, settings: Settings) -> None:
    monkeypatch.setattr(services, "get_settings", lambda: settings)
    monkeypatch.setattr("pdfsigner.core.signer.pdf_signer.get_settings", lambda: settings)


class TestGuiLtaWiring:
    def test_token_signing_builds_lta_handler_once_without_network(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        settings = _settings(tmp_path, tsa_url="https://tsa.example.test/tsr")
        pdf = _make_pdf(tmp_path / "doc.pdf")
        captured: dict[str, object] = {}
        from_calls: list[tuple[object, bool]] = []
        original_from_settings = LTAHandler.from_settings.__func__

        def spy_from_settings(cls, source, *, validate_connection=True):
            from_calls.append((source, validate_connection))
            return original_from_settings(cls, source, validate_connection=False)

        class FakeNSSHandler:
            def __init__(self, **kwargs: object) -> None:
                self.kwargs = kwargs

            def initialize(self) -> None:
                pass

            def connect_token(self) -> None:
                pass

            def authenticate(self, pin: str) -> None:
                pass

            def close(self) -> None:
                pass

        class FakeBatchManager:
            def __init__(self, handler: object, **kwargs: object) -> None:
                captured["handler"] = handler
                captured["kwargs"] = kwargs

            def sign_batch(self, **kwargs: object) -> BatchResult:
                captured["batch_kwargs"] = kwargs
                return BatchResult(
                    total=1,
                    successful=1,
                    failed=0,
                    results=[
                        SigningResult(
                            success=True,
                            input_path=pdf,
                            output_path=pdf.with_name("doc_signed.pdf"),
                        )
                    ],
                )

        monkeypatch.setattr(
            services.LTAHandler,
            "from_settings",
            classmethod(spy_from_settings),
        )
        monkeypatch.setattr(services, "NSSHandler", FakeNSSHandler)
        monkeypatch.setattr(services, "BatchManager", FakeBatchManager)
        _patch_signing_settings(monkeypatch, settings)
        monkeypatch.setattr(
            requests,
            "head",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("network I/O during setup")),
        )
        monkeypatch.setattr(
            requests,
            "post",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("network I/O during setup")),
        )

        outcome = services.sign_files(SignRequest(files=[pdf], pin="1234", dry_run=False))

        assert outcome.all_successful is True
        assert len(from_calls) == 1
        assert from_calls[0] == (settings, False)
        lta_handler = captured["kwargs"]["lta_handler"]
        assert isinstance(lta_handler, LTAHandler)
        assert lta_handler.tsa_config.url == "https://tsa.example.test/tsr"

    def test_pkcs12_signing_passes_lta_handler_without_network(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        p12_bundle: tuple[Path, str],
    ) -> None:
        p12_path, p12_password = p12_bundle
        settings = _settings(tmp_path, tsa_url="https://tsa.example.test/tsr")
        pdf = _make_pdf(tmp_path / "p12.pdf")
        captured: dict[str, object] = {}

        class FakeBatchManager:
            def __init__(self, **kwargs: object) -> None:
                captured.update(kwargs)

            def sign_batch(self, **kwargs: object) -> BatchResult:
                return BatchResult(
                    total=1,
                    successful=1,
                    failed=0,
                    results=[
                        SigningResult(
                            success=True,
                            input_path=pdf,
                            output_path=pdf.with_name("p12_signed.pdf"),
                        )
                    ],
                )

        monkeypatch.setattr(services, "BatchManager", FakeBatchManager)
        _patch_signing_settings(monkeypatch, settings)
        monkeypatch.setattr(
            requests,
            "head",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("network I/O during setup")),
        )
        monkeypatch.setattr(
            requests,
            "post",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("network I/O during setup")),
        )
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=p12_path,
            p12_password=p12_password,
        )

        outcome = services.sign_files(request)

        assert outcome.all_successful is True
        assert "signer" in captured
        assert isinstance(captured["lta_handler"], LTAHandler)
        assert captured["lta_handler"].tsa_config.url == "https://tsa.example.test/tsr"


class TestGuiSigningWarnings:
    def test_missing_tsa_warning_reaches_outcome_and_job_panel(
        self,
        qapp: object,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        p12_bundle: tuple[Path, str],
    ) -> None:
        p12_path, p12_password = p12_bundle
        settings = _settings(tmp_path, tsa_url="", ltv_enabled=False)
        _patch_signing_settings(monkeypatch, settings)
        pdf = _make_pdf(tmp_path / "no_tsa.pdf")
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=p12_path,
            p12_password=p12_password,
        )

        outcome = services.sign_files(request)

        assert outcome.all_successful is True
        assert outcome.results[0].success is True
        warning = "No TSA URL configured: signature will not include a trusted timestamp (B-T)."
        assert warning in outcome.results[0].warnings
        assert warning in outcome.warnings

        panel = JobPanel()
        try:
            panel.finish(
                "success",
                "Signed 1 file(s) successfully",
                folder=tmp_path,
                warnings=outcome.warnings,
            )
            assert not panel.warnings_label.isHidden()
            assert "No TSA URL configured" in panel.warnings_label.text()
            assert "No TSA URL configured" in panel.warnings_label.toolTip()
        finally:
            panel.deleteLater()

    def test_configured_tsa_failure_fails_signing_in_gui(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        p12_bundle: tuple[Path, str],
    ) -> None:
        p12_path, p12_password = p12_bundle
        settings = _settings(tmp_path, tsa_url="https://tsa.example.test/tsr", ltv_enabled=False)
        _patch_signing_settings(monkeypatch, settings)
        pdf = _make_pdf(tmp_path / "tsa_failure.pdf")
        output = tmp_path / "tsa_failure_signed.pdf"

        def failing_post(*args: object, **kwargs: object) -> None:
            raise requests.exceptions.ConnectionError("TSA unreachable")

        monkeypatch.setattr(requests, "post", failing_post)
        monkeypatch.setattr(
            requests,
            "head",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("unexpected HEAD validation")),
        )
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=p12_path,
            p12_password=p12_password,
        )

        outcome = services.sign_files(request)

        assert outcome.successful == 0
        assert outcome.failed == 1
        assert outcome.all_successful is False
        result = outcome.results[0]
        assert result.success is False
        assert result.output_path is None
        assert "timestamp" in (result.error or "").lower()
        assert any(
            "signature timestamp (tsa) failed" in warning.lower() for warning in result.warnings
        )
        assert any(
            "signature timestamp (tsa) failed" in warning.lower() for warning in outcome.warnings
        )
        assert not output.exists()

    @pytest.mark.parametrize("fail_open", [True, False])
    def test_archive_failure_fail_open_warning_vs_fail_closed_error(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        p12_bundle: tuple[Path, str],
        fail_open: bool,
    ) -> None:
        p12_path, p12_password = p12_bundle
        settings = _settings(
            tmp_path,
            tsa_url="",
            ltv_enabled=False,
            ltv_fail_open=fail_open,
            archive_ts_enabled=True,
            archive_ts_auto=True,
            archive_ts_tsa_urls=["https://archive.example.test/tsr"],
        )
        _patch_signing_settings(monkeypatch, settings)
        pdf = _make_pdf(tmp_path / f"archive_{fail_open}.pdf")
        output = tmp_path / f"archive_{fail_open}_signed.pdf"

        def failing_add(
            self: ArchiveTimestampManager,
            pdf_path: Path,
            *args: object,
            **kwargs: object,
        ) -> Path:
            raise RuntimeError("archive TSA unavailable")

        monkeypatch.setattr(ArchiveTimestampManager, "add_archive_timestamp", failing_add)
        monkeypatch.setattr(
            requests,
            "post",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("unexpected network I/O")),
        )
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=p12_path,
            p12_password=p12_password,
        )

        outcome = services.sign_files(request)

        if fail_open:
            assert outcome.all_successful is True
            assert output.exists()
            assert any(
                "archive timestamp failed (continuing)" in warning.lower()
                for warning in outcome.warnings
            )
        else:
            assert outcome.successful == 0
            assert outcome.failed == 1
            assert not output.exists()
            assert any(
                "archive timestamp failed" in warning.lower() for warning in outcome.warnings
            )
            assert "archive tsa unavailable" in (outcome.results[0].error or "").lower()

    def test_archive_success_uses_handler_timestampers_offline(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        p12_bundle: tuple[Path, str],
        dummy_timestamper: DummyTimeStamper,
    ) -> None:
        p12_path, p12_password = p12_bundle
        settings = _settings(
            tmp_path,
            tsa_url="",
            ltv_enabled=False,
            ltv_fail_open=False,
            archive_ts_enabled=True,
            archive_ts_auto=True,
            archive_ts_tsa_urls=["https://archive.example.test/tsr"],
        )
        _patch_signing_settings(monkeypatch, settings)
        captured_extra: list[object] = []

        def fake_archive_timestampers(self: LTAHandler, extra_urls=None):
            captured_extra.append(extra_urls)
            return [dummy_timestamper]

        monkeypatch.setattr(LTAHandler, "get_archive_timestampers", fake_archive_timestampers)
        monkeypatch.setattr(
            requests,
            "post",
            lambda *a, **k: (_ for _ in ()).throw(AssertionError("unexpected network I/O")),
        )
        pdf = _make_pdf(tmp_path / "archive_ok.pdf")
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=p12_path,
            p12_password=p12_password,
        )

        outcome = services.sign_files(request)

        assert outcome.all_successful is True, outcome.results[0].error
        output = outcome.results[0].output_path
        assert output is not None and output.exists()
        assert captured_extra == [["https://archive.example.test/tsr"]]
        timestamps = ArchiveTimestampManager([]).get_archive_timestamps(output)
        assert len(timestamps) == 1
        assert not any("archive timestamp failed" in w.lower() for w in outcome.warnings)


class TestPadesExpectationDisplay:
    def _dialog(
        self,
        qapp: object,
        tmp_path: Path,
        *,
        certificate: CertificateChoice | None = None,
        cert_chain_complete: bool | None = None,
        **setting_overrides: object,
    ) -> SignatureOptionsDialog:
        settings = _settings(
            tmp_path,
            signature_template="default",
            default_signature_reason="",
            default_signature_location="",
            default_signature_contact="",
            **setting_overrides,
        )
        return SignatureOptionsDialog(
            settings=settings,
            certificate=certificate,
            cert_chain_complete=cert_chain_complete,
        )

    def test_dialog_shows_expected_level_with_caveats_never_achieved(
        self, qapp: object, tmp_path: Path
    ) -> None:
        dialog = self._dialog(
            qapp,
            tmp_path,
            certificate=_choice(cert_chain_complete=True),
            tsa_url="https://tsa.example.test/tsr",
            ltv_enabled=True,
            ltv_fail_open=False,
            archive_ts_enabled=True,
            archive_ts_auto=True,
        )
        try:
            assert dialog.pades_expectation.level is PAdESLevel.B_LTA
            text = dialog.pades_expectation_label.text()
            assert "Expected PAdES level" in text
            assert "B-LTA" in text
            assert "pre-signing expectation" in text.lower()
            assert "verify after signing" in text.lower()
            assert "Caveats:" in text
            assert "achieved" not in text.lower()
            assert dialog.pades_expectation_label.accessibleName() == "Expected PAdES level"
            result = dialog.get_result()
            assert result.pades_expectation is dialog.pades_expectation
            assert result.expected_pades_level == "B-LTA"
        finally:
            dialog.deleteLater()

    def test_dialog_shows_missing_tsa_caveats(self, qapp: object, tmp_path: Path) -> None:
        dialog = self._dialog(qapp, tmp_path, tsa_url="", ltv_enabled=True)
        try:
            assert dialog.pades_expectation.level is PAdESLevel.B_B
            text = dialog.pades_expectation_label.text()
            assert "Expected PAdES level" in text
            assert "B-B" in text
            assert "No TSA URL configured" in text
            assert "verify after signing" in text.lower()
            assert "achieved" not in text.lower()
        finally:
            dialog.deleteLater()

    def test_incomplete_p12_chain_caveat_uses_selected_certificate_metadata(
        self,
        qapp: object,
        tmp_path: Path,
        p12_bundle: tuple[Path, str],
    ) -> None:
        p12_path, p12_password = p12_bundle
        choices = services.load_certificates(
            dry_run=False,
            p12_path=p12_path,
            p12_password=p12_password,
        )
        assert choices[0].cert_chain_complete is False
        dialog = self._dialog(
            qapp,
            tmp_path,
            certificate=choices[0],
            tsa_url="https://tsa.example.test/tsr",
            ltv_enabled=True,
        )
        try:
            assert dialog.pades_expectation.level is PAdESLevel.B_T
            text = dialog.pades_expectation_label.text()
            assert "Certificate chain is incomplete" in text
            assert "B-LT is not expected" in text
            assert "achieved" not in text.lower()
        finally:
            dialog.deleteLater()

    def test_certificate_choice_with_complete_chain_expects_b_lt(
        self, qapp: object, tmp_path: Path
    ) -> None:
        dialog = self._dialog(
            qapp,
            tmp_path,
            certificate=_choice(cert_chain_complete=True),
            tsa_url="https://tsa.example.test/tsr",
            ltv_enabled=True,
            ltv_fail_open=True,
        )
        try:
            assert dialog.pades_expectation.level is PAdESLevel.B_LT
            text = dialog.pades_expectation_label.text()
            assert "B-LT" in text
            assert "ltv_fail_open" in text
            assert "verify after signing" in text.lower()
            assert "achieved" not in text.lower()
        finally:
            dialog.deleteLater()


class TestPostSignVerificationGui:
    def test_real_p12_signing_normalizes_verification_result(
        self,
        qapp: object,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        p12_bundle: tuple[Path, str],
    ) -> None:
        p12_path, p12_password = p12_bundle
        settings = _settings(tmp_path, tsa_url="", ltv_enabled=False)
        _patch_signing_settings(monkeypatch, settings)
        pdf = _make_pdf(tmp_path / "verified_gui.pdf")
        request = SignRequest(
            files=[pdf],
            dry_run=False,
            certificate_source="pkcs12",
            p12_path=p12_path,
            p12_password=p12_password,
        )

        outcome = services.sign_files(request)

        assert outcome.all_successful is True
        result = outcome.results[0]
        assert result.success is True
        assert result.verified is True
        assert result.trusted is False
        assert result.pades_level == "B-B"
        assert result.verification_message == "Signature intact, certificate untrusted"
        assert "Signature intact, certificate untrusted" in result.warnings
        assert result.output_path is not None and result.output_path.exists()

    def test_normalize_results_maps_all_verification_states(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        def raw(name: str, verification: SignedOutputVerification | None, warnings=None):
            return SimpleNamespace(
                success=True,
                input_path=tmp_path / f"{name}.pdf",
                output_path=tmp_path / f"{name}_signed.pdf",
                error=None,
                signed_at=None,
                warnings=warnings or [],
                verification=verification,
            )

        results = services._normalize_results(
            [
                raw(
                    "trusted",
                    SignedOutputVerification(
                        checked=True,
                        signature_field="Sig1",
                        valid=True,
                        trusted=True,
                        pades_level=PAdESLevel.B_T,
                        status=SignatureStatus.VALID,
                        reasons=(),
                        error=None,
                    ),
                ),
                raw(
                    "untrusted",
                    SignedOutputVerification(
                        checked=True,
                        signature_field="Sig1",
                        valid=True,
                        trusted=False,
                        pades_level=PAdESLevel.B_LT,
                        status=SignatureStatus.INTACT_UNTRUSTED,
                        reasons=("Signer certificate is not trusted",),
                        error=None,
                    ),
                ),
                raw(
                    "invalid",
                    SignedOutputVerification(
                        checked=True,
                        signature_field="Sig1",
                        valid=False,
                        trusted=False,
                        pades_level=PAdESLevel.UNKNOWN,
                        status=SignatureStatus.INVALID,
                        reasons=("Signature has been modified",),
                        error=None,
                    ),
                ),
                raw(
                    "skipped",
                    SignedOutputVerification(
                        checked=False,
                        signature_field="Sig1",
                        valid=False,
                        trusted=False,
                        pades_level=PAdESLevel.UNKNOWN,
                        status=SignatureStatus.UNKNOWN,
                        reasons=("Verification skipped: encrypted PDF",),
                        error="encrypted_pdf",
                    ),
                    warnings=["Verification skipped: encrypted PDF"],
                ),
            ]
        )

        trusted, untrusted, invalid, skipped = results
        assert trusted.verified is True
        assert trusted.trusted is True
        assert trusted.pades_level == "B-T"
        assert trusted.verification_message is None
        assert untrusted.verified is True
        assert untrusted.trusted is False
        assert untrusted.pades_level == "B-LT"
        assert untrusted.verification_message == "Signature intact, certificate untrusted"
        assert invalid.verified is False
        assert invalid.trusted is False
        assert invalid.pades_level is None
        assert invalid.verification_message is not None
        assert "Signature has been modified" in invalid.verification_message
        assert skipped.verified is None
        assert skipped.trusted is None
        assert skipped.verification_message == "Verification skipped: encrypted PDF"
        assert skipped.verification_skipped_reason == "encrypted_pdf"


@pytest.fixture
def window(qapp, tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    settings = _settings(
        tmp_path,
        dry_run=True,
        recent_files_enabled=False,
        pin_cache_enabled=False,
        system_notifications_enabled=False,
        log_level="WARNING",
        theme="light",
    )
    monkeypatch.setattr("pdfsigner.config.settings._settings", settings)
    monkeypatch.setattr("pdfsigner.gui.main_window.get_settings", lambda: settings)
    store = RecentFilesStore(path=tmp_path / "recent.json")
    monkeypatch.setattr("pdfsigner.gui.main_window.get_recent_files_store", lambda: store)
    from pdfsigner.gui.main_window import MainWindow

    monkeypatch.setattr(MainWindow, "_load_dry_run_certificates", lambda self: None)
    main_window = MainWindow()
    yield main_window
    main_window.close()
    main_window.deleteLater()
    qapp.processEvents()


class TestPostSignVerificationMainWindow:
    def _finish(self, window, pdf: Path, result: SignFileResult) -> None:
        window.file_list.add_file(pdf)
        window._active_sign_files = [pdf]
        window._active_preflight_failed = {}
        window._on_sign_finished(
            SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[result],
                dry_run=False,
            )
        )

    def test_verified_output_added_to_list_and_validation_cache(
        self, window, tmp_path: Path
    ) -> None:
        pdf = _make_pdf(tmp_path / "verified.pdf")
        output = tmp_path / "verified_signed.pdf"
        output.write_bytes(b"%PDF-1.4 signed")

        self._finish(
            window,
            pdf,
            SignFileResult(
                success=True,
                input_path=pdf,
                output_path=output,
                verified=True,
                trusted=True,
                pades_level="B-B",
            ),
        )

        assert window.file_list.get_files() == [pdf, output]
        assert window.file_list.get_status(pdf) == "signed"
        assert window.file_list.get_message(pdf) == "Signed → verified_signed.pdf"
        assert window.file_list.get_status(output) == "signed"
        assert "Verified" in window.file_list.get_message(output)
        cached = window._validation_cache[output]
        assert cached.is_signed is True
        assert cached.all_valid is True
        assert cached.all_trusted is True
        assert cached.signatures[0].ltv_info.pades_level is PAdESLevel.B_B
        assert window.job_panel.status == "done"
        assert window.job_panel.property("status") == "success"
        assert window.toast.property("tone") == "success"
        assert "all verified" in window.job_panel.message_label.text()

    def test_untrusted_output_warns_and_never_shows_green_toast(
        self, window, tmp_path: Path
    ) -> None:
        pdf = _make_pdf(tmp_path / "untrusted.pdf")
        output = tmp_path / "untrusted_signed.pdf"
        output.write_bytes(b"%PDF-1.4 signed")

        self._finish(
            window,
            pdf,
            SignFileResult(
                success=True,
                input_path=pdf,
                output_path=output,
                verified=True,
                trusted=False,
                pades_level="B-B",
                verification_message="Signature intact, certificate untrusted",
            ),
        )

        assert window.file_list.get_status(pdf) == "signed"
        assert window.file_list.get_status(output) == "warning"
        assert window.file_list.get_message(output) == "Signature intact, certificate untrusted"
        cached = window._validation_cache[output]
        assert cached.is_signed is True
        assert cached.all_valid is False
        assert cached.all_trusted is False
        assert cached.signatures[0].status is SignatureStatus.INTACT_UNTRUSTED
        assert cached.signatures[0].integrity_ok is True
        assert cached.signatures[0].trusted is False
        assert window.job_panel.status == "warning"
        assert window.job_panel.property("status") == "warning"
        assert window.toast.property("tone") == "warning"
        assert "certificate untrusted" in window.job_panel.message_label.text()
        assert "Signature intact, certificate untrusted" in (window.job_panel.warnings_label.text())

    def test_failed_verification_marks_output_error_keeps_file_and_no_green_toast(
        self, window, tmp_path: Path
    ) -> None:
        pdf = _make_pdf(tmp_path / "failed.pdf")
        output = tmp_path / "failed_signed.pdf"
        output.write_bytes(b"%PDF-1.4 signed")

        self._finish(
            window,
            pdf,
            SignFileResult(
                success=True,
                input_path=pdf,
                output_path=output,
                verified=False,
                trusted=False,
                verification_message="Verification failed: Signature has been modified",
            ),
        )

        assert output.exists()
        assert window.file_list.get_status(pdf) == "signed"
        assert window.file_list.get_message(pdf) == "Signed → failed_signed.pdf"
        assert window.file_list.get_status(output) == "error"
        assert "Verification failed" in window.file_list.get_message(output)
        assert window.job_panel.status == "failed"
        assert window.job_panel.property("status") == "error"
        assert window.toast.property("tone") == "error"
        assert "verification failed" in window.job_panel.message_label.text().lower()
        cached = window._validation_cache[output]
        assert cached.is_signed is True
        assert cached.all_valid is False
        assert cached.signatures[0].status is SignatureStatus.INVALID

    def test_skipped_verification_warns_and_dedupes_resolved_output(
        self, window, tmp_path: Path
    ) -> None:
        pdf = _make_pdf(tmp_path / "skipped.pdf")
        output = tmp_path / "skipped_signed.pdf"
        output.write_bytes(b"%PDF-1.4 signed")
        window.file_list.add_file(output)
        window.file_list.add_file(pdf)

        window._active_sign_files = [pdf]
        window._active_preflight_failed = {}
        window._on_sign_finished(
            SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=output,
                        verified=None,
                        verification_message="Verification skipped: encrypted PDF",
                        warnings=["Verification skipped: encrypted PDF"],
                    )
                ],
                dry_run=False,
            )
        )

        assert window.file_list.get_files().count(output) == 1
        assert len(window.file_list.get_files()) == 2
        assert window.file_list.get_status(output) == "warning"
        assert window.file_list.get_message(output) == "Verification skipped: encrypted PDF"
        assert window.job_panel.status == "warning"
        assert window.toast.property("tone") == "warning"
        assert "verification skipped" in window.job_panel.message_label.text().lower()
        assert output in window._validation_cache


def test_dry_run_results_mark_verification_skipped(tmp_path: Path, monkeypatch) -> None:
    settings = _settings(tmp_path, dry_run=True)
    _patch_signing_settings(monkeypatch, settings)
    pdf = _make_pdf(tmp_path / "dry_run_verify.pdf")

    outcome = services.sign_files(SignRequest(files=[pdf], dry_run=True, simulation_delay=0.0))

    assert outcome.all_successful is True
    result = outcome.results[0]
    assert result.success is True
    assert result.verified is None
    assert result.trusted is None
    assert result.pades_level is None
    assert result.verification_message == "Verification skipped: dry-run mode"
    assert result.verification_skipped_reason == "dry_run"
    assert "Verification skipped: dry-run mode" in result.warnings


class TestPostSignVerificationNoExtraPrompt:
    def test_verified_signing_uses_single_pin_prompt(
        self, window, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, qapp: object
    ) -> None:
        from PySide6.QtWidgets import QDialog

        from pdfsigner.gui.signature_options import SignatureOptionsResult

        pdf = _make_pdf(tmp_path / "single_prompt.pdf")
        output = tmp_path / "single_prompt_signed.pdf"
        window.cert_selector.set_certificates([_choice()])
        window.cert_selector.select_by_key(_choice().selection_key)
        window.file_list.add_file(pdf)
        prompts: list[str] = []
        monkeypatch.setattr(
            "pdfsigner.gui.main_window.ask_pin",
            lambda parent, message=None, **kwargs: prompts.append(message) or "1234",
        )
        options = SignatureOptionsResult(
            appearance=SignatureAppearance(visible=False),
            template="",
            metadata={"reason": "", "location": "", "contact_info": ""},
        )

        class FakeOptionsDialog:
            def __init__(self, *args, **kwargs):
                pass

            def exec(self):
                return QDialog.DialogCode.Accepted

            def get_result(self):
                return options

        monkeypatch.setattr("pdfsigner.gui.main_window.SignatureOptionsDialog", FakeOptionsDialog)

        def fake_sign(request, *, progress_callback=None, cancel_event=None):
            return SignOutcome(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SignFileResult(
                        success=True,
                        input_path=pdf,
                        output_path=output,
                        verified=True,
                        trusted=True,
                        pades_level="B-B",
                    )
                ],
                dry_run=True,
            )

        monkeypatch.setattr("pdfsigner.gui.workers.sign_files", fake_sign)
        window.sign_files()
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            qapp.processEvents()
            if (
                not window._signing_active
                and not window._preflight_active
                and not any(thread.isRunning() for thread in list(window._threads))
                and output in window.file_list.get_files()
            ):
                break
            time.sleep(0.01)
        qapp.processEvents()

        assert len(prompts) == 1
        assert window.file_list.get_status(output) == "signed"
        assert window._validation_cache[output].all_trusted is True
        assert window.job_panel.status == "done"
        assert window.toast.property("tone") == "success"


class TestPostSignVerificationLocalizationAndMixedBatches:
    def test_spanish_skip_messages_have_no_double_prefix(self, tmp_path: Path) -> None:
        from types import SimpleNamespace

        from pdfsigner import i18n

        previous = i18n._current_translation
        try:
            i18n.set_language("es")
            encrypted = SimpleNamespace(
                success=True,
                input_path=tmp_path / "encrypted.pdf",
                output_path=tmp_path / "encrypted_signed.pdf",
                error=None,
                signed_at=None,
                warnings=["Verificación omitida: PDF cifrado"],
                verification=SignedOutputVerification(
                    checked=False,
                    signature_field="Signature1",
                    valid=False,
                    trusted=False,
                    pades_level=PAdESLevel.UNKNOWN,
                    status=SignatureStatus.UNKNOWN,
                    reasons=("Verificación omitida: PDF cifrado",),
                    error="encrypted_pdf",
                ),
                verification_skipped_reason="encrypted_pdf",
            )
            dry_run = SimpleNamespace(
                success=True,
                input_path=tmp_path / "dry.pdf",
                output_path=tmp_path / "dry_signed.pdf",
                error=None,
                signed_at=None,
                warnings=["Verificación omitida: modo simulación"],
                verification=None,
                verification_skipped_reason="dry_run",
            )

            encrypted_result, dry_run_result = services._normalize_results([encrypted, dry_run])

            assert encrypted_result.verified is None
            assert encrypted_result.verification_skipped_reason == "encrypted_pdf"
            assert encrypted_result.verification_message == "Verificación omitida: PDF cifrado"
            assert "Verificación omitida: Verificación" not in (
                encrypted_result.verification_message or ""
            )
            assert dry_run_result.verified is None
            assert dry_run_result.verification_skipped_reason == "dry_run"
            assert dry_run_result.verification_message == "Verificación omitida: modo simulación"
            assert "Verification skipped" not in (dry_run_result.verification_message or "")
            assert "Verificación omitida: Verificación" not in (
                dry_run_result.verification_message or ""
            )
        finally:
            i18n._current_translation = previous

    def test_mixed_verified_untrusted_failed_skipped_batch_precedence_and_retention(
        self, window, tmp_path: Path
    ) -> None:
        inputs = [_make_pdf(tmp_path / f"input_{index}.pdf") for index in range(4)]
        outputs = [tmp_path / f"input_{index}_signed.pdf" for index in range(4)]
        for output in outputs:
            output.write_bytes(b"%PDF-1.4 signed")
        # Pre-add one output to prove deduplication by resolved path.
        window.file_list.add_file(outputs[0])
        for path in inputs:
            window.file_list.add_file(path)
        results = [
            SignFileResult(
                success=True,
                input_path=inputs[0],
                output_path=outputs[0],
                verified=True,
                trusted=True,
                pades_level="B-B",
            ),
            SignFileResult(
                success=True,
                input_path=inputs[1],
                output_path=outputs[1],
                verified=True,
                trusted=False,
                pades_level="B-B",
                verification_message="Signature intact, certificate untrusted",
                warnings=["Signature intact, certificate untrusted"],
            ),
            SignFileResult(
                success=True,
                input_path=inputs[2],
                output_path=outputs[2],
                verified=False,
                trusted=False,
                verification_message="Verification failed: Signature has been modified",
                warnings=["Verification failed: Signature has been modified"],
            ),
            SignFileResult(
                success=True,
                input_path=inputs[3],
                output_path=outputs[3],
                verified=None,
                verification_message="Verification skipped: encrypted PDF",
                verification_skipped_reason="encrypted_pdf",
                warnings=["Verification skipped: encrypted PDF"],
            ),
        ]
        window._active_sign_files = list(inputs)
        window._active_preflight_failed = {}

        window._on_sign_finished(
            SignOutcome(
                total=4,
                successful=4,
                failed=0,
                results=results,
                dry_run=False,
            )
        )

        assert all(output.exists() for output in outputs)
        files = window.file_list.get_files()
        assert len(files) == 8
        assert all(files.count(output) == 1 for output in outputs)
        assert window.file_list.get_status(outputs[0]) == "signed"
        assert window.file_list.get_status(outputs[1]) == "warning"
        assert window.file_list.get_status(outputs[2]) == "error"
        assert window.file_list.get_status(outputs[3]) == "warning"
        assert set(window._validation_cache) >= set(outputs)
        assert window._validation_cache[outputs[1]].all_valid is False
        assert window._validation_cache[outputs[2]].all_valid is False
        assert window.job_panel.status == "failed"
        assert window.job_panel.property("status") == "error"
        assert window.toast.property("tone") == "error"
        assert "verification failed" in window.job_panel.message_label.text().lower()
        warning_details = window.job_panel.warnings_label.toolTip()
        assert "Signature intact, certificate untrusted" in warning_details
        assert "Verification skipped: encrypted PDF" in warning_details

    def test_mixed_untrusted_and_skipped_prefers_untrusted_warning(
        self, window, tmp_path: Path
    ) -> None:
        inputs = [_make_pdf(tmp_path / f"u_input_{index}.pdf") for index in range(3)]
        outputs = [tmp_path / f"u_input_{index}_signed.pdf" for index in range(3)]
        for output in outputs:
            output.write_bytes(b"%PDF-1.4 signed")
        for path in inputs:
            window.file_list.add_file(path)
        results = [
            SignFileResult(
                success=True,
                input_path=inputs[0],
                output_path=outputs[0],
                verified=True,
                trusted=True,
                pades_level="B-B",
            ),
            SignFileResult(
                success=True,
                input_path=inputs[1],
                output_path=outputs[1],
                verified=True,
                trusted=False,
                pades_level="B-B",
                verification_message="Signature intact, certificate untrusted",
                warnings=["Signature intact, certificate untrusted"],
            ),
            SignFileResult(
                success=True,
                input_path=inputs[2],
                output_path=outputs[2],
                verified=None,
                verification_message="Verification skipped: encrypted PDF",
                verification_skipped_reason="encrypted_pdf",
                warnings=["Verification skipped: encrypted PDF"],
            ),
        ]
        window._active_sign_files = list(inputs)
        window._active_preflight_failed = {}

        window._on_sign_finished(
            SignOutcome(
                total=3,
                successful=3,
                failed=0,
                results=results,
                dry_run=False,
            )
        )

        assert window.job_panel.status == "warning"
        assert window.job_panel.property("status") == "warning"
        assert window.toast.property("tone") == "warning"
        assert "Signature intact, certificate untrusted" in (window.job_panel.message_label.text())
