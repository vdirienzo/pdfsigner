"""Tests for the signing pipeline with injected signers and LTV warnings."""

from __future__ import annotations

import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.serialization import Encoding
from pyhanko.pdf_utils.reader import PdfFileReader

from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.signer.batch_manager import BatchManager
from pdfsigner.core.signer.pdf_signer import PDFSigner
from pdfsigner.core.signer.signing_pipeline import extract_cert_chain
from pdfsigner.exceptions import ConfigurationError
from tests.fixtures.test_certificates import (
    DEFAULT_P12_PASSWORD,
    create_basic_pkcs12,
    create_certificate_chain,
    create_pkcs12_file,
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
        assert result.warnings == []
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
        assert result.warnings == []
        assert len(captured) == 1
        assert _certificate_ders(captured[0]) == _certificate_ders(
            [chain["leaf_cert"], chain["intermediate_cert"], chain["root_cert"]]
        )


class TestLeafOnlyP12Warnings:
    def test_leaf_only_p12_with_ltv_warns_and_succeeds(
        self, sample_pdf: Path, tmp_path: Path, monkeypatch
    ):
        _patch_settings(monkeypatch, ltv_enabled=True, ltv_fail_open=True)
        path, password = create_basic_pkcs12(tmp_path / "leaf_only.p12")
        signer = create_pkcs12_signer(path, password)
        output_path = tmp_path / "signed_leaf.pdf"

        result = PDFSigner(signer=signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=True,
        )

        assert result.success is True, result.error
        assert output_path.exists()
        assert any(
            "ltv" in warning.lower() and "chain" in warning.lower() for warning in result.warnings
        )

    def test_leaf_only_p12_with_ltv_fail_open_false_fails(
        self, sample_pdf: Path, tmp_path: Path, monkeypatch
    ):
        _patch_settings(monkeypatch, ltv_enabled=True, ltv_fail_open=False)
        path, password = create_basic_pkcs12(tmp_path / "leaf_only.p12")
        signer = create_pkcs12_signer(path, password)
        output_path = tmp_path / "signed_leaf.pdf"

        result = PDFSigner(signer=signer).sign_pdf(
            sample_pdf,
            output_path=output_path,
            embed_ltv=True,
        )

        assert result.success is False
        assert result.output_path is None
        assert not output_path.exists()
        assert any(
            "ltv" in warning.lower() and "chain" in warning.lower() for warning in result.warnings
        )
        assert "ltv" in (result.error or "").lower() or "chain" in (result.error or "").lower()
