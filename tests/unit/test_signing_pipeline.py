"""Tests for the signing pipeline with injected signers and LTV warnings."""

from __future__ import annotations

import shutil
from datetime import UTC, datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest
import requests
from asn1crypto import keys as asn1_keys
from asn1crypto import x509 as asn1_x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import Encoding
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
from pyhanko_certvalidator.registry import SimpleCertificateStore

from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.signer.archive_ts_manager import ArchiveTimestampManager
from pdfsigner.core.signer.batch_manager import BatchManager
from pdfsigner.core.signer.lta_handler import LTAHandler, TSAConfig
from pdfsigner.core.signer.pdf_signer import PDFSigner
from pdfsigner.core.signer.signing_pipeline import (
    extract_cert_chain,
    is_certificate_chain_complete,
)
from pdfsigner.core.validator.post_sign import verify_signed_output
from pdfsigner.core.validator.validator_types import PAdESLevel
from pdfsigner.exceptions import ConfigurationError
from tests.fixtures.test_certificates import (
    DEFAULT_P12_PASSWORD,
    create_basic_pkcs12,
    create_certificate_chain,
    create_pkcs12_file,
    create_test_certificate,
)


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
        "archive_ts_tsa_urls": [],
        "signature_template": "",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _patch_settings(monkeypatch, **overrides):
    settings = _settings(**overrides)
    monkeypatch.setattr(
        "pdfsigner.core.signer.pdf_signer.get_settings",
        lambda: settings,
    )
    return settings


PDF_SECRET = "pdf-secret"  # noqa: S105


@pytest.fixture(autouse=True)
def _silence_audit(monkeypatch):
    monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
    monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)


@pytest.fixture(scope="module")
def p12_signer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("p12_signer")
    path, password = create_basic_pkcs12(directory / "signer.p12")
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


@pytest.fixture(scope="module")
def p12_chain_signer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("p12_chain_signer")
    chain = create_certificate_chain()
    path = directory / "chain.p12"
    create_pkcs12_file(
        path,
        chain["leaf_key"],
        chain["leaf_cert"],
        cas=[chain["root_cert"], chain["intermediate_cert"]],
        password=DEFAULT_P12_PASSWORD,
    )
    signer = create_pkcs12_signer(path, DEFAULT_P12_PASSWORD)
    return signer, chain


@pytest.fixture(scope="module")
def p12_leaf_intermediate_signer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("p12_leaf_intermediate_signer")
    chain = create_certificate_chain()
    path = directory / "leaf_intermediate.p12"
    create_pkcs12_file(
        path,
        chain["leaf_key"],
        chain["leaf_cert"],
        cas=[chain["intermediate_cert"]],
        password=DEFAULT_P12_PASSWORD,
    )
    signer = create_pkcs12_signer(path, DEFAULT_P12_PASSWORD)
    return signer, chain


def _certificate_ders(certificates) -> list[bytes]:
    return [cert.public_bytes(Encoding.DER) for cert in certificates]


def _signature_count(pdf_path: Path) -> int:
    with pdf_path.open("rb") as handle:
        reader = PdfFileReader(handle, strict=False)
        return len(list(reader.embedded_regular_signatures))


class TestRealSigningWithInjectedSigner:
    def test_sign_pdf_with_p12_signer_creates_one_signature(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(monkeypatch)
        output_path = tmp_path / "signed.pdf"

        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        assert result.success is True, result.error
        assert result.output_path == output_path
        assert output_path.exists()
        assert any("no tsa url" in warning.lower() for warning in result.warnings)
        assert not any("ltv" in warning.lower() for warning in result.warnings)
        assert _signature_count(output_path) == 1

    def test_batch_manager_signs_two_pdfs_with_one_injected_signer(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(monkeypatch)
        first_pdf = tmp_path / "first.pdf"
        second_pdf = tmp_path / "second.pdf"
        shutil.copyfile(sample_pdf, first_pdf)
        shutil.copyfile(sample_pdf, second_pdf)

        with pytest.MonkeyPatch.context() as mp:
            # Ensure the PKCS#11 path is never used when a signer is injected.
            mp.setattr(
                "pyhanko.sign.pkcs11.PKCS11Signer",
                lambda *args, **kwargs: (_ for _ in ()).throw(
                    AssertionError("PKCS11Signer must not be used")
                ),
            )
            manager = BatchManager(signer=p12_signer)
            result = manager.sign_batch([first_pdf, second_pdf])

        assert result.total == 2
        assert result.successful == 2
        assert result.failed == 0
        outputs = [item.output_path for item in result.results]
        assert all(output is not None and output.exists() for output in outputs)
        assert all(_signature_count(output) == 1 for output in outputs if output is not None)

    def test_injected_signer_never_uses_nss_handler(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(monkeypatch)

        class ExplodingNSSHandler:
            def __init__(self, *args, **kwargs):
                raise AssertionError("NSSHandler must not be instantiated")

        monkeypatch.setattr(
            "pdfsigner.core.signer.pdf_signer.NSSHandler",
            ExplodingNSSHandler,
        )
        monkeypatch.setattr(
            "pyhanko.sign.pkcs11.PKCS11Signer",
            lambda *args, **kwargs: (_ for _ in ()).throw(
                AssertionError("PKCS11Signer must not be used")
            ),
        )
        output_path = tmp_path / "signed.pdf"

        pdf_signer = PDFSigner(signer=p12_signer)
        assert pdf_signer.nss_handler is None
        assert pdf_signer._create_signer() is p12_signer
        result = pdf_signer.sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        assert result.success is True, result.error
        assert output_path.exists()

    def test_pdf_signer_and_batch_manager_require_nss_or_signer(self):
        with pytest.raises(ConfigurationError):
            PDFSigner()
        with pytest.raises(ConfigurationError):
            BatchManager()

    def test_create_remote_still_allowed_without_local_credentials(self, monkeypatch):
        remote = object()
        monkeypatch.setattr(
            "pdfsigner.core.remote.remote_signer.create_remote_signer",
            lambda config: remote,
        )

        instance = PDFSigner.create_remote(
            service_url="https://qtsp.example.test",
            credential_id="credential",
            access_token="token",  # noqa: S106
        )

        assert instance._remote_signer is remote


class TestCertificateChainExtraction:
    def test_extract_cert_chain_dedupes_and_orders_leaf_to_root(self, tmp_path: Path):
        chain = create_certificate_chain()
        path = tmp_path / "unordered_chain.p12"
        create_pkcs12_file(
            path,
            chain["leaf_key"],
            chain["leaf_cert"],
            cas=[
                chain["root_cert"],
                chain["intermediate_cert"],
                chain["root_cert"],
                chain["leaf_cert"],
            ],
            password=DEFAULT_P12_PASSWORD,
        )
        signer = create_pkcs12_signer(path, DEFAULT_P12_PASSWORD)

        extracted = extract_cert_chain(signer)

        assert _certificate_ders(extracted) == _certificate_ders(
            [chain["leaf_cert"], chain["intermediate_cert"], chain["root_cert"]]
        )

    def test_sign_pdf_passes_ordered_chain_to_ltv(
        self, sample_pdf: Path, p12_chain_signer, tmp_path: Path, monkeypatch
    ):
        signer, chain = p12_chain_signer
        _patch_settings(monkeypatch, ltv_enabled=True, ltv_fail_open=True)
        captured: list[list] = []

        def fake_embed(self, pdf_path, cert_chain):
            captured.append(cert_chain)

        monkeypatch.setattr(PDFSigner, "_embed_ltv_info", fake_embed)
        output_path = tmp_path / "signed_with_chain.pdf"

        result = PDFSigner(signer=signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=True,
        )

        assert result.success is True, result.error
        assert any("no tsa url" in warning.lower() for warning in result.warnings)
        assert not any("ltv" in warning.lower() for warning in result.warnings)
        assert len(captured) == 1
        assert _certificate_ders(captured[0]) == _certificate_ders(
            [chain["leaf_cert"], chain["intermediate_cert"], chain["root_cert"]]
        )

    def test_leaf_intermediate_without_root_embeds_available_chain_with_warning(
        self, sample_pdf: Path, p12_leaf_intermediate_signer, tmp_path: Path, monkeypatch
    ):
        signer, chain = p12_leaf_intermediate_signer
        _patch_settings(monkeypatch, ltv_enabled=True, ltv_fail_open=True)
        captured: list[list] = []

        def fake_embed(self, pdf_path, cert_chain):
            captured.append(cert_chain)

        monkeypatch.setattr(PDFSigner, "_embed_ltv_info", fake_embed)
        output_path = tmp_path / "signed_leaf_intermediate.pdf"

        result = PDFSigner(signer=signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=True,
        )

        assert result.success is True, result.error
        assert output_path.exists()
        assert len(captured) == 1
        assert _certificate_ders(captured[0]) == _certificate_ders(
            [chain["leaf_cert"], chain["intermediate_cert"]]
        )
        assert any("incomplete" in warning.lower() for warning in result.warnings)
        assert any("chain" in warning.lower() for warning in result.warnings)

    def test_non_x509_element_marks_chain_incomplete(self):
        assert is_certificate_chain_complete([]) is False
        assert is_certificate_chain_complete([MagicMock()]) is False


class TestIncompleteChainLtvPolicy:
    def test_leaf_only_attempts_embedding_and_succeeds_under_fail_open(
        self, sample_pdf: Path, tmp_path: Path, monkeypatch
    ):
        _patch_settings(monkeypatch, ltv_enabled=True, ltv_fail_open=True)
        path, password = create_basic_pkcs12(tmp_path / "leaf_only.p12")
        signer = create_pkcs12_signer(path, password)
        output_path = tmp_path / "signed_leaf.pdf"
        captured: list[list] = []

        def fake_embed(self, pdf_path, cert_chain):
            captured.append(cert_chain)

        monkeypatch.setattr(PDFSigner, "_embed_ltv_info", fake_embed)
        result = PDFSigner(signer=signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=True,
        )

        assert result.success is True, result.error
        assert output_path.exists()
        assert len(captured) == 1
        assert len(captured[0]) == 1
        assert captured[0][0].public_bytes(Encoding.DER) == signer.signing_cert.dump()
        assert any(
            "ltv" in warning.lower() and "chain" in warning.lower() for warning in result.warnings
        )

    def test_leaf_only_attempts_embedding_then_fails_under_fail_closed(
        self, sample_pdf: Path, tmp_path: Path, monkeypatch
    ):
        _patch_settings(monkeypatch, ltv_enabled=True, ltv_fail_open=False)
        path, password = create_basic_pkcs12(tmp_path / "leaf_only.p12")
        signer = create_pkcs12_signer(path, password)
        output_path = tmp_path / "signed_leaf.pdf"
        captured: list[list] = []

        def fake_embed(self, pdf_path, cert_chain):
            captured.append(cert_chain)

        monkeypatch.setattr(PDFSigner, "_embed_ltv_info", fake_embed)
        result = PDFSigner(signer=signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=True,
        )

        assert result.success is False
        assert result.output_path is None
        assert not output_path.exists()
        assert len(captured) == 1
        assert any(
            "ltv" in warning.lower() and "chain" in warning.lower() for warning in result.warnings
        )
        assert "ltv" in (result.error or "").lower() or "chain" in (result.error or "").lower()

    @pytest.mark.parametrize("fail_open", [True, False])
    def test_leaf_only_embedding_error_respects_fail_open(
        self, sample_pdf: Path, tmp_path: Path, monkeypatch, fail_open: bool
    ):
        _patch_settings(monkeypatch, ltv_enabled=True, ltv_fail_open=fail_open)
        path, password = create_basic_pkcs12(tmp_path / "leaf_only.p12")
        signer = create_pkcs12_signer(path, password)
        output_path = tmp_path / "signed_leaf.pdf"
        attempts: list[list] = []

        def failing_embed(self, pdf_path, cert_chain):
            attempts.append(cert_chain)
            raise RuntimeError("simulated DSS failure")

        monkeypatch.setattr(PDFSigner, "_embed_ltv_info", failing_embed)
        result = PDFSigner(signer=signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=True,
        )

        assert len(attempts) == 1
        if fail_open:
            assert result.success is True, result.error
            assert output_path.exists()
            assert any("embedding failed" in warning.lower() for warning in result.warnings)
        else:
            assert result.success is False
            assert result.output_path is None
            assert not output_path.exists()
            assert "simulated dss failure" in (result.error or "").lower()

    def test_empty_chain_skips_dss_embedding(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(monkeypatch, ltv_enabled=True, ltv_fail_open=True)
        output_path = tmp_path / "signed_empty_chain.pdf"
        captured: list[list] = []

        monkeypatch.setattr(PDFSigner, "_extract_cert_chain", lambda self, signer: [])
        monkeypatch.setattr(
            PDFSigner,
            "_embed_ltv_info",
            lambda self, pdf_path, cert_chain: captured.append(cert_chain),
        )
        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=True,
        )

        assert result.success is True, result.error
        assert output_path.exists()
        assert captured == []
        assert any("no certificate chain" in warning.lower() for warning in result.warnings)


class TestSigningWarningsAndArchiveOverrides:
    def test_missing_tsa_url_adds_warning(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(monkeypatch, tsa_url="")
        output_path = tmp_path / "missing_tsa.pdf"

        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        assert result.success is True, result.error
        assert any("no tsa url configured" in warning.lower() for warning in result.warnings)
        assert not any("ltv" in warning.lower() for warning in result.warnings)

    def test_configured_tsa_failure_fails_signing_without_downgrade(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(
            monkeypatch,
            tsa_url="https://tsa.example.test/tsr",
            ltv_enabled=False,
        )
        output_path = tmp_path / "tsa_failed.pdf"

        def failing_post(*args, **kwargs):
            raise requests.exceptions.ConnectionError("TSA offline")

        monkeypatch.setattr("requests.post", failing_post)

        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        assert result.success is False
        assert result.output_path is None
        assert not output_path.exists()
        assert result.error_code == "tsa_failed"
        assert "timestamp" in (result.error or "").lower()
        assert any(
            "signature timestamp (tsa) failed" in warning.lower() for warning in result.warnings
        )

    def test_archive_enabled_without_auto_warns_without_attempting(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(
            monkeypatch,
            tsa_url="",
            ltv_enabled=False,
            archive_ts_enabled=True,
            archive_ts_auto=False,
        )
        output_path = tmp_path / "archive_auto_disabled.pdf"

        def forbidden_manager(*args, **kwargs):
            raise AssertionError("archive manager must not be instantiated")

        monkeypatch.setattr(
            "pdfsigner.core.signer.pdf_signer.ArchiveTimestampManager",
            forbidden_manager,
        )

        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        assert result.success is True, result.error
        assert any("archive_ts_auto" in warning for warning in result.warnings)
        assert not any(
            "archive timestamp skipped: encrypted" in warning for warning in result.warnings
        )

    @pytest.mark.parametrize("fail_open", [True, False])
    def test_archive_failure_fail_open_warning_vs_fail_closed_error(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch, fail_open: bool
    ):
        _patch_settings(
            monkeypatch,
            tsa_url="",
            ltv_enabled=False,
            ltv_fail_open=fail_open,
            archive_ts_enabled=True,
            archive_ts_auto=True,
            archive_ts_tsa_urls=["https://archive.example.test/tsr"],
        )
        output_path = tmp_path / f"archive_failure_{fail_open}.pdf"

        def failing_add(self, pdf_path, *args, **kwargs):
            raise RuntimeError("archive TSA unavailable")

        def forbidden_post(*args, **kwargs):
            raise AssertionError("archive manager failure must be simulated offline")

        monkeypatch.setattr(ArchiveTimestampManager, "add_archive_timestamp", failing_add)
        monkeypatch.setattr("requests.post", forbidden_post)

        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        if fail_open:
            assert result.success is True, result.error
            assert output_path.exists()
            assert any(
                "archive timestamp failed (continuing)" in warning.lower()
                for warning in result.warnings
            )
        else:
            assert result.success is False
            assert result.output_path is None
            assert not output_path.exists()
            assert any("archive timestamp failed" in warning.lower() for warning in result.warnings)
            assert "archive tsa unavailable" in (result.error or "").lower()

    def test_archive_uses_handler_timestampers_with_explicit_override_urls(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(
            monkeypatch,
            tsa_url="",
            ltv_enabled=False,
            ltv_fail_open=True,
            archive_ts_enabled=False,
            archive_ts_auto=False,
        )
        handler = MagicMock()
        handler.tsa_config.url = ""
        handler.get_archive_timestampers.return_value = []
        output_path = tmp_path / "archive_override.pdf"

        result = PDFSigner(signer=p12_signer, lta_handler=handler).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
            add_archive_ts=True,
            archive_ts_tsa_urls=["https://override.example.test/tsr"],
        )

        assert result.success is True, result.error
        handler.get_archive_timestampers.assert_called_once_with(
            ["https://override.example.test/tsr"]
        )
        assert any(
            "archive timestamp skipped: no tsa url configured" in warning.lower()
            for warning in result.warnings
        )

    def test_add_archive_ts_false_suppresses_configured_auto_archive(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(
            monkeypatch,
            tsa_url="",
            ltv_enabled=False,
            archive_ts_enabled=True,
            archive_ts_auto=True,
            archive_ts_tsa_urls=["https://archive.example.test/tsr"],
        )
        output_path = tmp_path / "archive_disabled_override.pdf"

        def forbidden_manager(*args, **kwargs):
            raise AssertionError("archive timestamp must be suppressed")

        monkeypatch.setattr(
            "pdfsigner.core.signer.pdf_signer.ArchiveTimestampManager",
            forbidden_manager,
        )

        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
            add_archive_ts=False,
        )

        assert result.success is True, result.error
        assert not any("archive timestamp" in warning.lower() for warning in result.warnings)

    def test_configured_primary_tsa_archive_fail_closed_no_bogus_signature_warning(
        self,
        sample_pdf: Path,
        p12_signer,
        tmp_path: Path,
        monkeypatch,
        dummy_timestamper: DummyTimeStamper,
    ):
        _patch_settings(
            monkeypatch,
            tsa_url="https://tsa.example.test/tsr",
            ltv_enabled=False,
            ltv_fail_open=False,
            archive_ts_enabled=True,
            archive_ts_auto=True,
            archive_ts_tsa_urls=["https://archive.example.test/tsr"],
        )
        handler = LTAHandler(TSAConfig(url="https://tsa.example.test/tsr"))
        monkeypatch.setattr(handler, "get_timestamper", lambda: dummy_timestamper)

        def failing_add(self, pdf_path, *args, **kwargs):
            raise RuntimeError("Archive TSA timestamp server unavailable")

        monkeypatch.setattr(ArchiveTimestampManager, "add_archive_timestamp", failing_add)
        output_path = tmp_path / "primary_tsa_archive_fail_closed.pdf"

        result = PDFSigner(signer=p12_signer, lta_handler=handler).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        assert result.success is False
        assert result.output_path is None
        assert not output_path.exists()
        assert "archive timestamp failed" in (result.error or "").lower()
        assert "archive tsa timestamp server unavailable" in (result.error or "").lower()
        assert any("archive timestamp failed" in warning.lower() for warning in result.warnings)
        assert not any("signature timestamp" in warning.lower() for warning in result.warnings)
        assert "signature timestamp" not in (result.error or "").lower()

    def test_configured_tsa_prepare_error_keeps_signature_timestamp_warning(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(
            monkeypatch,
            tsa_url="https://tsa.example.test/tsr",
            ltv_enabled=False,
        )
        handler = LTAHandler(TSAConfig(url="https://tsa.example.test/tsr"))

        def failing_get_timestamper():
            raise RuntimeError("cannot initialize TSA client")

        monkeypatch.setattr(handler, "get_timestamper", failing_get_timestamper)
        output_path = tmp_path / "tsa_prepare_failed.pdf"

        result = PDFSigner(signer=p12_signer, lta_handler=handler).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        assert result.success is False
        assert result.output_path is None
        assert not output_path.exists()
        assert result.error_code == "tsa_failed"
        assert "signature timestamp" in (result.error or "").lower()
        assert "cannot initialize tsa client" in (result.error or "").lower()
        assert any(
            "signature timestamp (tsa) failed" in warning.lower() for warning in result.warnings
        )


class TestPostSignAutoVerification:
    def test_real_sign_auto_verifies_output_bb(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        from pdfsigner.core.validator.post_sign import SignedOutputVerification
        from pdfsigner.core.validator.validator_types import PAdESLevel

        _patch_settings(monkeypatch)
        output_path = tmp_path / "auto_verified.pdf"

        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        assert result.success is True, result.error
        assert output_path.exists()
        assert isinstance(result.verification, SignedOutputVerification)
        assert result.verification.checked is True
        assert result.verification.valid is True
        assert result.verification.trusted is False
        assert result.verification.signature_field == result.field_name
        assert result.pades_level == PAdESLevel.B_B
        assert result.verification.pades_level == PAdESLevel.B_B
        assert any("untrusted" in warning.lower() for warning in result.warnings)

    def test_auto_verification_disabled_skips_with_warning(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(monkeypatch, auto_verify_after_signing=False)
        monkeypatch.setattr(
            "pdfsigner.core.signer.pdf_signer.verify_signed_output",
            lambda *args, **kwargs: (_ for _ in ()).throw(
                AssertionError("verification must not run when disabled")
            ),
        )
        output_path = tmp_path / "auto_verify_disabled.pdf"

        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        assert result.success is True, result.error
        assert output_path.exists()
        assert result.verification is None
        assert result.pades_level is None
        assert result.field_name
        assert any(
            "verification skipped: automatic post-sign verification is disabled" in warning.lower()
            for warning in result.warnings
        )

    def test_verification_exception_is_non_fatal_and_keeps_output(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        _patch_settings(monkeypatch)

        def failing_verify(*args, **kwargs):
            raise RuntimeError("validator exploded")

        monkeypatch.setattr(
            "pdfsigner.core.signer.pdf_signer.verify_signed_output",
            failing_verify,
        )
        output_path = tmp_path / "verification_exception.pdf"

        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        assert result.success is True, result.error
        assert output_path.exists()
        assert result.verification is not None
        assert result.verification.checked is False
        assert result.verification.valid is False
        assert result.pades_level is None
        assert any(
            "post-sign verification failed: validator exploded" in warning.lower()
            for warning in result.warnings
        )

    def test_invalid_verification_preserves_desktop_output_and_warns(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        from pdfsigner.core.validator.post_sign import SignedOutputVerification
        from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus

        _patch_settings(monkeypatch)
        verification = SignedOutputVerification(
            checked=True,
            signature_field="Signature1",
            valid=False,
            trusted=False,
            pades_level=PAdESLevel.UNKNOWN,
            status=SignatureStatus.INVALID,
            reasons=("Signature has been modified",),
            error=None,
        )
        monkeypatch.setattr(
            "pdfsigner.core.signer.pdf_signer.verify_signed_output",
            lambda *args, **kwargs: verification,
        )
        output_path = tmp_path / "verification_invalid.pdf"

        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
        )

        assert result.success is True, result.error
        assert output_path.exists()
        assert result.verification is verification
        assert result.pades_level == PAdESLevel.UNKNOWN
        assert any(
            "post-sign verification failed" in warning.lower()
            and "signature has been modified" in warning.lower()
            for warning in result.warnings
        )

    def test_encrypted_pdf_is_verified_with_password(self, tmp_path: Path, p12_signer, monkeypatch):
        import fitz

        _patch_settings(monkeypatch)
        source = tmp_path / "encrypted.pdf"
        doc = fitz.open()
        try:
            page = doc.new_page(width=400, height=300)
            page.insert_text((40, 60), "Encrypted input")
            doc.save(
                str(source),
                encryption=fitz.PDF_ENCRYPT_AES_256,
                owner_pw="owner-secret",
                user_pw="pdf-secret",
            )
        finally:
            doc.close()
        captured: dict[str, object] = {}

        def spy_verify(pdf_path, *, signature_field=None, policy=None, password=None):
            captured["password"] = password
            return verify_signed_output(
                pdf_path,
                signature_field=signature_field,
                policy=policy,
                password=password,
            )

        monkeypatch.setattr(
            "pdfsigner.core.signer.pdf_signer.verify_signed_output",
            spy_verify,
        )
        output_path = tmp_path / "encrypted_signed.pdf"

        result = PDFSigner(signer=p12_signer).sign_pdf(
            source,
            output_path=output_path,
            embed_ltv=False,
            password=PDF_SECRET,  # noqa: S106
        )

        assert result.success is True, result.error
        assert output_path.exists()
        assert captured["password"] == PDF_SECRET
        assert result.verification is not None
        assert result.verification.checked is True
        assert result.verification.valid is True
        assert result.verification.trusted is False
        assert result.pades_level == PAdESLevel.B_B
        assert result.verification_skipped_reason is None
        assert not any("Verification skipped" in warning for warning in result.warnings)
        assert any(
            "untrusted" in warning.lower() or "not trusted" in warning.lower()
            for warning in result.warnings
        )

    def test_verification_receives_password_and_resolved_field(
        self, sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
    ):
        from pdfsigner.core.validator.post_sign import SignedOutputVerification
        from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus

        _patch_settings(monkeypatch)
        captured: dict[str, object] = {}

        def spy_verify(pdf_path, *, signature_field=None, policy=None, password=None):
            captured["path"] = pdf_path
            captured["signature_field"] = signature_field
            captured["password"] = password
            return SignedOutputVerification(
                checked=True,
                signature_field=signature_field,
                valid=True,
                trusted=False,
                pades_level=PAdESLevel.B_B,
                status=SignatureStatus.INTACT_UNTRUSTED,
                reasons=("Signer certificate is not trusted",),
                error=None,
            )

        monkeypatch.setattr(
            "pdfsigner.core.signer.pdf_signer.verify_signed_output",
            spy_verify,
        )
        output_path = tmp_path / "spy.pdf"

        result = PDFSigner(signer=p12_signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=False,
            password=PDF_SECRET,  # noqa: S106
        )

        assert result.success is True, result.error
        assert result.field_name
        assert captured["path"] == output_path
        assert captured["signature_field"] == result.field_name
        assert captured["password"] == PDF_SECRET


def test_incremental_visual_stamps_apply_once_per_page_on_same_writer(monkeypatch):
    from types import SimpleNamespace

    from PIL import Image

    from pdfsigner.core.signer import signing_pipeline

    render_calls: list[object] = []
    style_rotations: list[int] = []
    applied: list[dict[str, object]] = []

    def fake_render_stamp_image(*args, **kwargs):
        render_calls.append((args, kwargs))
        return Image.new("RGB", (100, 50), "white")

    class FakeStamp:
        def __init__(self, writer, box, text_params):
            self.writer = writer
            self.box = box
            self.text_params = text_params

        def apply(self, page_index, x, y):
            applied.append(
                {
                    "page": page_index,
                    "x": x,
                    "y": y,
                    "width": self.box.width,
                    "height": self.box.height,
                }
            )
            self.writer.add_stream_to_page(page_index, object())

    class FakeStyle:
        def __init__(self, rotation):
            self.rotation = rotation

        def create_stamp(self, writer, box, text_params):
            return FakeStamp(writer, box, text_params)

    def fake_build_style(image, page_rotation=0, **kwargs):
        style_rotations.append(page_rotation)
        return FakeStyle(page_rotation)

    class FakeWriter:
        def __init__(self):
            self.stream_pages: list[int] = []

        def add_stream_to_page(self, page_index, stream_ref, resources=None, prepend=False):
            self.stream_pages.append(page_index)

    class FakeReader:
        root = {"/Pages": {"/Count": 3}}

    monkeypatch.setattr(signing_pipeline, "render_stamp_image", fake_render_stamp_image)
    monkeypatch.setattr(signing_pipeline, "build_image_stamp_style", fake_build_style)
    rotations = {1: 90, 2: 270}
    monkeypatch.setattr(
        signing_pipeline,
        "get_page_rotation",
        lambda reader, page_index: rotations.get(page_index, 0),
    )

    writer = FakeWriter()
    positions = [
        SimpleNamespace(page=1, x=10, y=20, width=100, height=50),
        SimpleNamespace(page=2, x=30, y=40, width=120, height=60),
        SimpleNamespace(page=1, x=50, y=60, width=100, height=50),
    ]
    applied_count = signing_pipeline._apply_incremental_visual_stamps(
        writer,
        FakeReader(),
        positions,
        SimpleNamespace(visible=True),
        Path("input.pdf"),
        "Signer",
        "Org",
        None,
    )

    assert applied_count == 2
    assert len(render_calls) == 1
    assert style_rotations == [90, 270]
    assert writer.stream_pages == [1, 2]
    assert applied == [
        {"page": 1, "x": 10.0, "y": 20.0, "width": 100.0, "height": 50.0},
        {"page": 2, "x": 30.0, "y": 40.0, "width": 120.0, "height": 60.0},
    ]


def test_incremental_visual_stamps_skip_invisible_and_excluded_pages(monkeypatch):
    from types import SimpleNamespace

    from pdfsigner.core.signer import signing_pipeline

    def forbidden_render(*args, **kwargs):
        raise AssertionError("invisible appearance must not render a stamp")

    monkeypatch.setattr(signing_pipeline, "render_stamp_image", forbidden_render)

    assert (
        signing_pipeline._apply_incremental_visual_stamps(
            object(),
            object(),
            [SimpleNamespace(page=1, x=0, y=0, width=10, height=10)],
            SimpleNamespace(visible=False),
            Path("input.pdf"),
            None,
            None,
            None,
        )
        == 0
    )

    monkeypatch.setattr(
        signing_pipeline,
        "render_stamp_image",
        lambda *args, **kwargs: __import__("PIL.Image", fromlist=["Image"]).new(
            "RGB", (10, 10), "white"
        ),
    )
    monkeypatch.setattr(signing_pipeline, "build_image_stamp_style", lambda *a, **k: None)

    assert (
        signing_pipeline._apply_incremental_visual_stamps(
            object(),
            object(),
            [SimpleNamespace(page=0, x=0, y=0, width=10, height=10)],
            SimpleNamespace(visible=True),
            Path("input.pdf"),
            None,
            None,
            None,
            excluded_pages={0},
        )
        == 0
    )


def test_auto_verification_performs_no_nss_or_pkcs11_calls(
    sample_pdf: Path, p12_signer, tmp_path: Path, monkeypatch
):
    _patch_settings(monkeypatch)
    create_calls: list[bytes | None] = []
    original_create = PDFSigner._create_signer

    def spy_create(self, cert_id=None):
        create_calls.append(cert_id)
        return original_create(self, cert_id)

    def exploding(*args, **kwargs):
        raise AssertionError("post-sign verification must not use NSS/PKCS#11")

    monkeypatch.setattr(PDFSigner, "_create_signer", spy_create)
    monkeypatch.setattr("pdfsigner.core.signer.pdf_signer.NSSHandler", exploding)
    monkeypatch.setattr("pyhanko.sign.pkcs11.PKCS11Signer", exploding)
    output_path = tmp_path / "no_token_verification.pdf"

    result = PDFSigner(signer=p12_signer).sign_pdf(
        sample_pdf,
        output_path=output_path,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert result.verification is not None
    assert result.verification.checked is True
    assert result.verification.valid is True
    assert output_path.exists()
    assert len(create_calls) == 1
