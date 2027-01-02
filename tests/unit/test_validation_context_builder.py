"""Tests for validation context construction and offline DSS/policy handling."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import fitz
import pytest
from asn1crypto import crl as asn1_crl
from asn1crypto import ocsp as asn1_ocsp
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko.sign.validation.dss import DocumentSecurityStore

from pdfsigner.core.certificate.trust_store import TrustStore
from pdfsigner.core.validator import validation_context as vc_module
from pdfsigner.core.validator.validation_context import (
    RevocationInfoUnavailableError,
    ValidationPolicy,
    build_validation_context,
)


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Tests"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def _make_cert(
    cn: str,
    *,
    key=None,
    issuer: x509.Certificate | None = None,
    issuer_key=None,
    ca: bool = True,
    days: int = 365,
) -> tuple[x509.Certificate, object]:
    key = key or rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = _name(cn)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer is not None else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=days))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=not ca,
                content_commitment=not ca,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=ca,
                crl_sign=ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
    )
    if issuer is not None and issuer_key is not None:
        builder = builder.add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer.public_key()),
            critical=False,
        )
        cert = builder.sign(issuer_key, hashes.SHA256())
    else:
        cert = builder.sign(key, hashes.SHA256())
    return cert, key


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _make_pdf(path: Path) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=300, height=400)
        page.insert_text((40, 60), "Validation context test")
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _make_dss_pdf(
    path: Path,
    *,
    certs: list[x509.Certificate],
    crl_cert: tuple[x509.Certificate, object] | None = None,
    include_ocsp: bool = True,
) -> Path:
    _make_pdf(path)
    certs_asn1 = [asn1_x509.Certificate.load(_der(cert)) for cert in certs]
    crls = []
    if crl_cert is not None:
        issuer_cert, issuer_key = crl_cert
        now = datetime.now(UTC)
        crl_obj = (
            x509.CertificateRevocationListBuilder()
            .issuer_name(issuer_cert.subject)
            .last_update(now - timedelta(days=1))
            .next_update(now + timedelta(days=7))
            .add_revoked_certificate(
                x509.RevokedCertificateBuilder()
                .serial_number(1234)
                .revocation_date(now - timedelta(days=1))
                .build()
            )
            .sign(issuer_key, hashes.SHA256())
        )
        crls.append(asn1_crl.CertificateList.load(crl_obj.public_bytes(serialization.Encoding.DER)))
    ocsps = []
    if include_ocsp:
        ocsps.append(asn1_ocsp.OCSPResponse({"response_status": "try_later"}))
    with open(path, "r+b") as stream:
        writer = IncrementalPdfFileWriter(stream)
        DocumentSecurityStore.supply_dss_in_writer(
            writer,
            None,
            certs=certs_asn1,
            crls=crls,
            ocsps=ocsps,
            embed_roots=True,
        )
        writer.write_in_place()
    return path


def _sign_pdf_with_cert(tmp_path: Path, cert: x509.Certificate, key) -> Path:
    key_path = tmp_path / "key.pem"
    cert_path = tmp_path / "cert.pem"
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(_pem(cert))
    signer = signers.SimpleSigner.load(
        key_file=str(key_path),
        cert_file=str(cert_path),
        key_passphrase=None,
    )
    source = tmp_path / "source.pdf"
    _make_pdf(source)
    output = tmp_path / "signed.pdf"
    with open(source, "rb") as inf:
        writer = IncrementalPdfFileWriter(inf)
        result = signers.sign_pdf(
            writer,
            signers.PdfSignatureMetadata(field_name="Signature1"),
            signer=signer,
            new_field_spec=SigFieldSpec(sig_field_name="Signature1"),
        )
        output.write_bytes(result.getbuffer())
    return output


class TestBuildValidationContext:
    def test_dss_fixture_offline_never_uses_fetchers(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        root, root_key = _make_cert("DSS Root CA")
        payload, _ = _make_cert("DSS Leaf", issuer=root, issuer_key=root_key, ca=False)
        pdf = _make_dss_pdf(tmp_path / "dss.pdf", certs=[root, payload], crl_cert=(root, root_key))

        def _forbidden(*args, **kwargs):
            raise AssertionError("network fetchers must not be used offline")

        monkeypatch.setattr(vc_module, "RequestsFetcherBackend", _forbidden)
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]

        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            policy = ValidationPolicy(use_system_roots=False, allow_network=False)
            vc = build_validation_context(reader, store, policy=policy)

        assert vc is not None
        assert vc.revinfo_manager is not None
        assert list(vc.certificate_registry)  # DSS certs were loaded

    def test_allow_network_uses_requests_fetcher_backend_timeout(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        captured: dict[str, object] = {}

        class FakeFetcherBackend:
            def __init__(self, per_request_timeout: int):
                captured["timeout"] = per_request_timeout
                self.per_request_timeout = per_request_timeout

        class FakeValidationContext:
            def __init__(self, **kwargs):
                captured["kwargs"] = kwargs

        monkeypatch.setattr(vc_module, "RequestsFetcherBackend", FakeFetcherBackend)
        monkeypatch.setattr(vc_module, "ValidationContext", FakeValidationContext)
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        pdf = _make_pdf(tmp_path / "plain.pdf")

        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            policy = ValidationPolicy(
                use_system_roots=False,
                allow_network=True,
                revocation_mode="hard-fail",
                network_timeout=7,
            )
            result = build_validation_context(reader, store, policy=policy)

        assert isinstance(result, FakeValidationContext)
        assert captured["timeout"] == 7
        kwargs = captured["kwargs"]
        assert kwargs["allow_fetching"] is True
        assert isinstance(kwargs["fetcher_backend"], FakeFetcherBackend)
        assert kwargs["trust_roots"] == []

    def test_moment_plus_network_raises_value_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        pdf = _make_pdf(tmp_path / "plain.pdf")
        moment = datetime.now(UTC) - timedelta(days=1)
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            with pytest.raises(ValueError, match="network|moment"):
                build_validation_context(
                    reader,
                    store,
                    policy=ValidationPolicy(use_system_roots=False, allow_network=True),
                    moment=moment,
                )

    @pytest.mark.parametrize("mode", ["hard-fail", "require"])
    def test_mandatory_revocation_without_dss_raises_actionable_error(
        self, tmp_path: Path, mode: str
    ):
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        pdf = _make_pdf(tmp_path / "plain.pdf")
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            with pytest.raises(RevocationInfoUnavailableError, match="[Rr]evocation"):
                build_validation_context(
                    reader,
                    store,
                    policy=ValidationPolicy(
                        use_system_roots=False,
                        allow_network=False,
                        revocation_mode=mode,  # type: ignore[arg-type]
                    ),
                )

    @pytest.mark.parametrize("mode", ["hard-fail", "require"])
    def test_mandatory_revocation_with_dss_builds(self, tmp_path: Path, mode: str):
        root, root_key = _make_cert("Mandatory Root")
        pdf = _make_dss_pdf(
            tmp_path / "dss.pdf", certs=[root], crl_cert=(root, root_key), include_ocsp=False
        )
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            vc = build_validation_context(
                reader,
                store,
                policy=ValidationPolicy(
                    use_system_roots=False,
                    allow_network=False,
                    revocation_mode=mode,  # type: ignore[arg-type]
                ),
            )
        assert vc is not None

    def test_use_system_roots_false_never_passes_none_trust_roots(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        captured: dict[str, object] = {}

        class FakeValidationContext:
            def __init__(self, **kwargs):
                captured.update(kwargs)

        monkeypatch.setattr(vc_module, "ValidationContext", FakeValidationContext)
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        pdf = _make_pdf(tmp_path / "plain.pdf")
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            build_validation_context(
                reader,
                store,
                policy=ValidationPolicy(use_system_roots=False, allow_network=False),
            )
        assert "trust_roots" in captured
        assert captured["trust_roots"] is not None
        assert captured["trust_roots"] == []

    def test_use_system_roots_false_with_custom_root_converts_der(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        captured: dict[str, object] = {}

        class FakeValidationContext:
            def __init__(self, **kwargs):
                captured.update(kwargs)

        monkeypatch.setattr(vc_module, "ValidationContext", FakeValidationContext)
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        root, _ = _make_cert("Custom Root")
        cert_file = tmp_path / "root.pem"
        cert_file.write_bytes(_pem(root))
        store.add_custom_ca(cert_file)
        pdf = _make_pdf(tmp_path / "plain.pdf")
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            build_validation_context(
                reader,
                store,
                policy=ValidationPolicy(use_system_roots=False, allow_network=False),
            )
        trust_roots = captured["trust_roots"]
        assert isinstance(trust_roots, list)
        assert len(trust_roots) == 1
        assert isinstance(trust_roots[0], asn1_x509.Certificate)
        assert trust_roots[0].serial_number == root.serial_number

    def test_use_system_roots_true_without_bundle_keeps_explicit_custom_only(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        captured: dict[str, object] = {}

        class FakeValidationContext:
            def __init__(self, **kwargs):
                captured.update(kwargs)

        monkeypatch.setattr(vc_module, "ValidationContext", FakeValidationContext)
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        root, _ = _make_cert("Custom Extra Root")
        cert_file = tmp_path / "root.pem"
        cert_file.write_bytes(_pem(root))
        store.add_custom_ca(cert_file)
        pdf = _make_pdf(tmp_path / "plain.pdf")
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            build_validation_context(
                reader,
                store,
                policy=ValidationPolicy(use_system_roots=True, allow_network=False),
            )
        roots = captured.get("trust_roots")
        assert roots is not None
        assert isinstance(roots, list) and len(roots) == 1
        assert roots[0].serial_number == root.serial_number
        assert "extra_trust_roots" not in captured

    def test_use_system_roots_true_with_bundle_loads_explicit_roots(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        captured: dict[str, object] = {}

        class FakeValidationContext:
            def __init__(self, **kwargs):
                captured.update(kwargs)

        monkeypatch.setattr(vc_module, "ValidationContext", FakeValidationContext)
        system_root, _ = _make_cert("System Root")
        bundle = tmp_path / "bundle.pem"
        bundle.write_bytes(_pem(system_root))
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [bundle]
        pdf = _make_pdf(tmp_path / "plain.pdf")
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            build_validation_context(
                reader,
                store,
                policy=ValidationPolicy(use_system_roots=True, allow_network=False),
            )
        roots = captured["trust_roots"]
        assert isinstance(roots, list)
        assert any(cert.serial_number == system_root.serial_number for cert in roots)

    def test_dss_merges_extra_other_certs_and_roots(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        root, root_key = _make_cert("DSS Merge Root")
        extra, _ = _make_cert("Extra Other Cert", ca=False)
        pdf = _make_dss_pdf(
            tmp_path / "dss.pdf", certs=[root], crl_cert=(root, root_key), include_ocsp=False
        )
        captured: dict[str, object] = {}

        class FakeDSS:
            def __init__(self):
                self.include_revinfo = None

            def as_validation_context(self, kwargs, include_revinfo=True):
                captured["kwargs"] = dict(kwargs)
                self.include_revinfo = include_revinfo
                return "vc-sentinel"

        fake_dss = FakeDSS()
        monkeypatch.setattr(
            vc_module.DocumentSecurityStore, "read_dss", classmethod(lambda cls, reader: fake_dss)
        )
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            result = build_validation_context(
                reader,
                store,
                policy=ValidationPolicy(use_system_roots=False, allow_network=False),
                extra_other_certs=[_der(extra)],
            )
        assert result == "vc-sentinel"
        assert fake_dss.include_revinfo is True
        kwargs = captured["kwargs"]
        assert kwargs["trust_roots"] == []
        other = kwargs["other_certs"]
        assert any(cert.serial_number == extra.serial_number for cert in other)

    def test_self_signed_root_in_trust_roots_validates_trusted_real(self, tmp_path: Path):
        cert, key = _make_cert("Self Signed Signer", ca=False)
        pdf = _sign_pdf_with_cert(tmp_path, cert, key)
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        policy = ValidationPolicy(use_system_roots=False, allow_network=False)
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            vc = build_validation_context(reader, store, policy=policy, trust_roots=[cert])
            sig = reader.embedded_regular_signatures[0]
            status = validate_pdf_signature(
                embedded_sig=sig,
                signer_validation_context=vc,
                ts_validation_context=vc,
            )
        assert status.intact is True
        assert status.valid is True
        assert status.trusted is True

    def test_revocation_mode_policy_is_preserved(self, tmp_path: Path):
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        pdf = _make_pdf(tmp_path / "plain.pdf")
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            vc = build_validation_context(
                reader,
                store,
                policy=ValidationPolicy(
                    use_system_roots=False,
                    allow_network=False,
                    revocation_mode="soft-fail",
                ),
            )
        assert vc.revinfo_policy.revocation_checking_policy.essential is False

    def test_invalid_revocation_mode_rejected(self):
        with pytest.raises(ValueError):
            ValidationPolicy(revocation_mode="bogus")  # type: ignore[arg-type]

    def test_naive_moment_rejected(self, tmp_path: Path):
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        pdf = _make_pdf(tmp_path / "plain.pdf")
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            with pytest.raises(ValueError, match="timezone"):
                build_validation_context(
                    reader,
                    store,
                    policy=ValidationPolicy(use_system_roots=False),
                    moment=datetime(2024, 1, 1, 12, 0),
                )


class TestDSSRevocationPolicyGuards:
    def _certs_only_dss_pdf(self, tmp_path: Path) -> Path:
        root, _ = _make_cert("Certs Only Root CA")
        return _make_dss_pdf(
            tmp_path / "certs_only.pdf",
            certs=[root],
            crl_cert=None,
            include_ocsp=False,
        )

    @pytest.mark.parametrize("mode", ["hard-fail", "require"])
    def test_certs_only_dss_without_revinfo_raises(self, tmp_path: Path, mode: str):
        pdf = self._certs_only_dss_pdf(tmp_path)
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            with pytest.raises(RevocationInfoUnavailableError, match="[Rr]evocation"):
                build_validation_context(
                    reader,
                    store,
                    policy=ValidationPolicy(
                        use_system_roots=False,
                        allow_network=False,
                        revocation_mode=mode,  # type: ignore[arg-type]
                    ),
                )

    def test_certs_only_dss_with_explicit_ocsp_allows_mandatory_revocation(self, tmp_path: Path):
        pdf = self._certs_only_dss_pdf(tmp_path)
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        explicit_ocsp = asn1_ocsp.OCSPResponse({"response_status": "try_later"}).dump()
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            vc = build_validation_context(
                reader,
                store,
                policy=ValidationPolicy(
                    use_system_roots=False,
                    allow_network=False,
                    revocation_mode="require",
                ),
                ocsps=[explicit_ocsp],
            )
        assert vc is not None

    def test_certs_only_dss_soft_fail_still_builds(self, tmp_path: Path):
        pdf = self._certs_only_dss_pdf(tmp_path)
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            vc = build_validation_context(
                reader,
                store,
                policy=ValidationPolicy(
                    use_system_roots=False,
                    allow_network=False,
                    revocation_mode="soft-fail",
                ),
            )
        assert vc is not None

    def test_corrupt_dss_raises_controlled_parse_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        pdf = self._certs_only_dss_pdf(tmp_path)
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "no-bundle.pem"]

        def _raise(_reader):
            raise ValueError("invalid certificate stream")

        monkeypatch.setattr(
            vc_module.DocumentSecurityStore,
            "read_dss",
            classmethod(lambda cls, reader: _raise(reader)),
        )
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            with pytest.raises(vc_module.DSSParseError, match="DSS"):
                build_validation_context(
                    reader,
                    store,
                    policy=ValidationPolicy(use_system_roots=False, allow_network=False),
                )


class TestRootSelectionAlwaysExplicit:
    def test_root_kwargs_system_and_custom_deduped(
        self, tmp_path: Path
    ):
        shared, _ = _make_cert("Shared Root CA")
        system_only, _ = _make_cert("System Only Root CA")
        custom_only, _ = _make_cert("Custom Only Root CA")
        store = TrustStore(
            custom_ca_dir=tmp_path / "cas",
            system_ca_loader=lambda: [shared, system_only, shared],
        )
        store.add_custom_ca_bytes(_pem(custom_only))
        store.add_custom_ca_bytes(_pem(shared))
        kwargs = vc_module._root_kwargs(
            store,
            ValidationPolicy(use_system_roots=True, allow_network=False),
            None,
        )
        roots = kwargs["trust_roots"]
        assert roots is not None
        assert "extra_trust_roots" not in kwargs
        serials = [cert.serial_number for cert in roots]
        assert len(serials) == len(set(serials)) == 3
        assert set(serials) == {
            shared.serial_number,
            system_only.serial_number,
            custom_only.serial_number,
        }

    def test_root_kwargs_system_disabled_returns_custom_only(
        self, tmp_path: Path
    ):
        system_root, _ = _make_cert("Disabled System Root")
        custom_root, _ = _make_cert("Enabled Custom Root")
        store = TrustStore(
            custom_ca_dir=tmp_path / "cas",
            system_ca_loader=lambda: [system_root],
        )
        store.add_custom_ca_bytes(_pem(custom_root))
        kwargs = vc_module._root_kwargs(
            store,
            ValidationPolicy(use_system_roots=False, allow_network=False),
            None,
        )
        roots = kwargs["trust_roots"]
        assert roots is not None
        assert [cert.serial_number for cert in roots] == [custom_root.serial_number]

    def test_root_kwargs_empty_system_and_custom_is_explicit_empty(
        self, tmp_path: Path
    ):
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_loader=lambda: [])
        kwargs = vc_module._root_kwargs(
            store,
            ValidationPolicy(use_system_roots=True, allow_network=False),
            None,
        )
        assert kwargs == {"trust_roots": []}

    def test_root_kwargs_loader_failure_preserves_custom(
        self, tmp_path: Path
    ):
        custom_root, _ = _make_cert("Fallback Custom Root")
        store = TrustStore(custom_ca_dir=tmp_path / "cas")

        def failing_loader():
            raise RuntimeError("loader exploded")

        store._system_ca_loader = failing_loader
        store.add_custom_ca_bytes(_pem(custom_root))
        kwargs = vc_module._root_kwargs(
            store,
            ValidationPolicy(use_system_roots=True, allow_network=False),
            None,
        )
        roots = kwargs["trust_roots"]
        assert roots is not None
        assert [cert.serial_number for cert in roots] == [custom_root.serial_number]

    def test_root_kwargs_none_store_loads_native_roots_explicitly(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        native_root, _ = _make_cert("Native Root")
        monkeypatch.setattr(
            vc_module.trust_sources,
            "load_platform_system_certificates",
            lambda: [native_root],
        )
        kwargs = vc_module._root_kwargs(
            None,
            ValidationPolicy(use_system_roots=True, allow_network=False),
            None,
        )
        assert kwargs["trust_roots"] is not None
        assert [cert.serial_number for cert in kwargs["trust_roots"]] == [
            native_root.serial_number
        ]

        monkeypatch.setattr(
            vc_module.trust_sources,
            "load_platform_system_certificates",
            lambda: [],
        )
        empty_kwargs = vc_module._root_kwargs(
            None,
            ValidationPolicy(use_system_roots=True, allow_network=False),
            None,
        )
        assert empty_kwargs == {"trust_roots": []}

    def test_root_kwargs_explicit_trust_roots_deduped(self):
        cert, _ = _make_cert("Explicit Root")
        kwargs = vc_module._root_kwargs(
            None,
            ValidationPolicy(use_system_roots=False, allow_network=False),
            [cert, cert],
        )
        assert len(kwargs["trust_roots"]) == 1
        assert kwargs["trust_roots"][0].serial_number == cert.serial_number

    def test_build_validation_context_never_passes_none_trust_roots_when_empty(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        captured: dict[str, object] = {}

        class FakeValidationContext:
            def __init__(self, **kwargs):
                captured.update(kwargs)

        monkeypatch.setattr(vc_module, "ValidationContext", FakeValidationContext)
        store = TrustStore(custom_ca_dir=tmp_path / "cas", system_ca_loader=lambda: [])
        pdf = _make_pdf(tmp_path / "plain.pdf")
        with open(pdf, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            build_validation_context(
                reader,
                store,
                policy=ValidationPolicy(use_system_roots=True, allow_network=False),
            )
        assert "trust_roots" in captured
        assert captured["trust_roots"] == []
        assert "trust_roots" in captured and captured["trust_roots"] is not None
        assert "extra_trust_roots" not in captured
