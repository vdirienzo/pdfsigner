"""Integration tests for offline trust, historical timestamp and DocTimeStamp validation."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path

import fitz
import pytest
from asn1crypto import crl as asn1_crl
from asn1crypto import keys as asn1_keys
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec, SigSeedSubFilter
from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
from pyhanko.sign.validation.dss import DocumentSecurityStore
from pyhanko_certvalidator.context import ValidationContext
from pyhanko_certvalidator.registry import SimpleCertificateStore

from pdfsigner.core.certificate.trust_store import TrustStore
from pdfsigner.core.validator import validation_context as vc_module
from pdfsigner.core.validator.pdf_validator import PDFValidator, SignatureStatus
from pdfsigner.core.validator.validation_context import ValidationPolicy


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Tests"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def _make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _make_cert(
    cn: str,
    *,
    key=None,
    issuer: x509.Certificate | None = None,
    issuer_key=None,
    ca: bool = True,
    not_before_days: int = -1,
    not_after_days: int = 365,
    time_stamping: bool = False,
    crl_url: str | None = None,
) -> tuple[x509.Certificate, object]:
    key = key or _make_key()
    now = datetime.now(UTC)
    subject = _name(cn)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer.subject if issuer is not None else subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + timedelta(days=not_before_days))
        .not_valid_after(now + timedelta(days=not_after_days))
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
    if time_stamping:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.TIME_STAMPING]),
            critical=False,
        )
    if crl_url:
        builder = builder.add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[x509.UniformResourceIdentifier(crl_url)],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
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


def _make_crl(
    issuer_cert: x509.Certificate,
    issuer_key,
    *,
    revoked_serial: int | None = None,
    last_update_days: int = -1,
    next_update_days: int = 7,
) -> x509.CertificateRevocationList:
    now = datetime.now(UTC)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_cert.subject)
        .last_update(now + timedelta(days=last_update_days))
        .next_update(now + timedelta(days=next_update_days))
    )
    if revoked_serial is not None:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(revoked_serial)
            .revocation_date(now - timedelta(days=2))
            .build()
        )
    return builder.sign(issuer_key, hashes.SHA256())


def _write_signer_material(
    tmp_path: Path, cert: x509.Certificate, key, chain: list[x509.Certificate]
) -> signers.SimpleSigner:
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
    chain_files = None
    if chain:
        chain_path = tmp_path / "chain.pem"
        chain_path.write_bytes(b"\n".join(_pem(c) for c in chain))
        chain_files = (str(chain_path),)
    return signers.SimpleSigner.load(
        key_file=str(key_path),
        cert_file=str(cert_path),
        ca_chain_files=chain_files,
        key_passphrase=None,
    )


def _make_pdf(path: Path, text: str = "Trust validation test") -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=500)
        page.insert_text((40, 60), text)
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _sign_pdf(
    tmp_path: Path,
    *,
    cert: x509.Certificate,
    key,
    chain: list[x509.Certificate],
    field_name: str = "Signature1",
    timestamper: DummyTimeStamper | None = None,
    pades_lta: bool = False,
    lta_validation_context: ValidationContext | None = None,
) -> Path:
    signer = _write_signer_material(tmp_path, cert, key, chain)
    source = tmp_path / "source.pdf"
    _make_pdf(source)
    output = tmp_path / "signed.pdf"
    metadata_kwargs: dict[str, object] = {"field_name": field_name}
    if pades_lta:
        metadata_kwargs.update(
            {
                "subfilter": SigSeedSubFilter.PADES,
                "embed_validation_info": True,
                "use_pades_lta": True,
                "validation_context": lta_validation_context,
            }
        )
    with open(source, "rb") as inf:
        writer = IncrementalPdfFileWriter(inf)
        result = signers.sign_pdf(
            writer,
            signers.PdfSignatureMetadata(**metadata_kwargs),  # type: ignore[arg-type]
            signer=signer,
            timestamper=timestamper,
            new_field_spec=SigFieldSpec(sig_field_name=field_name),
        )
        output.write_bytes(result.getbuffer())
    return output


def _make_timestamper(
    tsa_cert: x509.Certificate,
    tsa_key,
    *,
    embedded: list[x509.Certificate],
    fixed_dt: datetime | None = None,
) -> DummyTimeStamper:
    tsa_asn1 = asn1_x509.Certificate.load(_der(tsa_cert))
    tsa_key_asn1 = asn1_keys.PrivateKeyInfo.load(
        tsa_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    embedded_asn1 = [asn1_x509.Certificate.load(_der(c)) for c in embedded]
    return DummyTimeStamper(
        tsa_asn1,
        tsa_key_asn1,
        certs_to_embed=SimpleCertificateStore.from_certs(embedded_asn1),
        fixed_dt=fixed_dt or datetime.now(UTC),
    )


def _add_dss(
    path: Path,
    *,
    certs: list[x509.Certificate],
    crls: list[x509.CertificateRevocationList] | None = None,
    ocsps: list[bytes] | None = None,
) -> None:
    certs_asn1 = [asn1_x509.Certificate.load(_der(c)) for c in certs]
    crls_asn1 = [
        asn1_crl.CertificateList.load(c.public_bytes(serialization.Encoding.DER))
        for c in (crls or [])
    ]
    with open(path, "r+b") as stream:
        writer = IncrementalPdfFileWriter(stream)
        DocumentSecurityStore.supply_dss_in_writer(
            writer,
            None,
            certs=certs_asn1,
            crls=crls_asn1,
        )
        writer.write_in_place()


def _root_asn1(cert: x509.Certificate) -> asn1_x509.Certificate:
    return asn1_x509.Certificate.load(_der(cert))


@dataclass
class PKI:
    root_cert: x509.Certificate
    root_key: object
    intermediate_cert: x509.Certificate
    intermediate_key: object
    leaf_cert: x509.Certificate
    leaf_key: object
    tmp_path: Path

    @property
    def chain(self) -> list[x509.Certificate]:
        return [self.root_cert, self.intermediate_cert]

    def trust_store(self) -> TrustStore:
        store = TrustStore(custom_ca_dir=self.tmp_path / "trusted_cas")
        store._system_ca_paths = [self.tmp_path / "missing-system-bundle.pem"]
        return store

    def trusting_root_store(self) -> TrustStore:
        store = self.trust_store()
        root_file = self.tmp_path / "root-ca.pem"
        root_file.write_bytes(_pem(self.root_cert))
        store.add_custom_ca(root_file)
        return store

    def offline_policy(self, **overrides) -> ValidationPolicy:
        defaults = {"use_system_roots": False, "allow_network": False}
        defaults.update(overrides)
        return ValidationPolicy(**defaults)

    def validator(self, *, trust_root: bool = True, **policy_overrides) -> PDFValidator:
        store = self.trusting_root_store() if trust_root else self.trust_store()
        return PDFValidator(
            trust_store=store,
            policy=self.offline_policy(**policy_overrides),
        )


@pytest.fixture
def pki(tmp_path: Path) -> PKI:
    root_cert, root_key = _make_cert("Test Root CA", ca=True)
    intermediate_cert, intermediate_key = _make_cert(
        "Test Intermediate CA", issuer=root_cert, issuer_key=root_key, ca=True
    )
    leaf_cert, leaf_key = _make_cert(
        "Test Signer",
        issuer=intermediate_cert,
        issuer_key=intermediate_key,
        ca=False,
        crl_url="http://crl.example.test/intermediate.crl",
    )
    return PKI(
        root_cert=root_cert,
        root_key=root_key,
        intermediate_cert=intermediate_cert,
        intermediate_key=intermediate_key,
        leaf_cert=leaf_cert,
        leaf_key=leaf_key,
        tmp_path=tmp_path,
    )


class TestTrustValidationOffline:
    def test_self_signed_is_intact_untrusted_not_valid(self, tmp_path: Path):
        cert, key = _make_cert("Self Signed Signer", ca=False)
        pdf = _sign_pdf(tmp_path, cert=cert, key=key, chain=[])
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "missing.pem"]
        validator = PDFValidator(
            trust_store=store,
            policy=ValidationPolicy(use_system_roots=False, allow_network=False),
        )
        result = validator.validate(pdf)
        assert result.is_signed is True
        assert result.error is None
        assert result.all_valid is False
        assert result.all_trusted is False
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.INTACT_UNTRUSTED
        assert sig.trusted is False
        assert sig.integrity_ok is True
        assert sig.trust_anchor is None
        assert sig.trust_problem is not None
        assert "not trusted" in sig.status_message.lower()

    def test_trusting_self_signed_certificate_makes_it_valid(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        def _forbidden(*args, **kwargs):
            raise AssertionError("network must not be used")

        monkeypatch.setattr(vc_module, "RequestsFetcherBackend", _forbidden)
        cert, key = _make_cert("Self Signed Signer", ca=False)
        pdf = _sign_pdf(tmp_path, cert=cert, key=key, chain=[])
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "missing.pem"]
        cert_file = tmp_path / "self-signed.pem"
        cert_file.write_bytes(_pem(cert))
        store.add_trusted_certificate(cert_file)
        validator = PDFValidator(
            trust_store=store,
            policy=ValidationPolicy(use_system_roots=False, allow_network=False),
        )
        result = validator.validate(pdf)
        assert result.is_signed is True
        assert result.all_valid is True
        assert result.all_trusted is True
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.VALID
        assert sig.trusted is True
        assert sig.integrity_ok is True
        assert sig.trust_anchor is not None
        assert "Self Signed Signer" in sig.trust_anchor
        assert sig.trust_problem is None

    def test_wrong_ca_keeps_signature_untrusted(self, pki: PKI):
        pdf = _sign_pdf(pki.tmp_path, cert=pki.leaf_cert, key=pki.leaf_key, chain=pki.chain)
        store = pki.trust_store()
        other_root, _ = _make_cert("Unrelated Root CA", ca=True)
        other_file = pki.tmp_path / "other-root.pem"
        other_file.write_bytes(_pem(other_root))
        store.add_custom_ca(other_file)
        validator = PDFValidator(
            trust_store=store,
            policy=pki.offline_policy(),
        )
        result = validator.validate(pdf)
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.INTACT_UNTRUSTED
        assert sig.trusted is False
        assert sig.integrity_ok is True
        assert result.all_valid is False

        trusted_validator = pki.validator()
        trusted_result = trusted_validator.validate(pdf)
        assert trusted_result.signatures[0].status == SignatureStatus.VALID
        assert trusted_result.signatures[0].trusted is True
        assert trusted_result.all_trusted is True

    def test_expired_leaf_is_reported_expired(self, tmp_path: Path):
        root_cert, root_key = _make_cert("Expiry Root CA", ca=True)
        expired_cert, expired_key = _make_cert(
            "Expired Leaf",
            issuer=root_cert,
            issuer_key=root_key,
            ca=False,
            not_before_days=-400,
            not_after_days=-30,
        )
        pdf = _sign_pdf(tmp_path, cert=expired_cert, key=expired_key, chain=[root_cert])
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "missing.pem"]
        root_file = tmp_path / "root.pem"
        root_file.write_bytes(_pem(root_cert))
        store.add_custom_ca(root_file)
        validator = PDFValidator(
            trust_store=store,
            policy=ValidationPolicy(use_system_roots=False, allow_network=False),
        )
        result = validator.validate(pdf)
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.EXPIRED
        assert sig.trusted is False
        assert sig.integrity_ok is True
        assert "expired" in sig.status_message.lower()
        assert result.all_valid is False
        assert result.all_trusted is False

    def test_tampered_pdf_is_invalid(self, pki: PKI):
        pdf = _sign_pdf(pki.tmp_path, cert=pki.leaf_cert, key=pki.leaf_key, chain=pki.chain)
        tampered = pki.tmp_path / "tampered.pdf"
        doc = fitz.open(pdf)
        try:
            page = doc[0]
            page.insert_text((40, 120), "TAMPERED")
            doc.save(str(tampered), incremental=False)
        finally:
            doc.close()
        result = pki.validator().validate(tampered)
        assert result.is_signed is True
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.INVALID
        assert sig.integrity_ok is False
        assert sig.trusted is False
        assert result.all_valid is False
        assert result.all_trusted is False

    def test_crl_in_dss_offline_reports_revoked(self, pki: PKI, monkeypatch: pytest.MonkeyPatch):
        def _forbidden(*args, **kwargs):
            raise AssertionError("network must not be used")

        monkeypatch.setattr(vc_module, "RequestsFetcherBackend", _forbidden)
        pdf = _sign_pdf(pki.tmp_path, cert=pki.leaf_cert, key=pki.leaf_key, chain=pki.chain)
        crl = _make_crl(
            pki.intermediate_cert,
            pki.intermediate_key,
            revoked_serial=pki.leaf_cert.serial_number,
        )
        _add_dss(
            pdf,
            certs=[pki.root_cert, pki.intermediate_cert, pki.leaf_cert],
            crls=[crl],
        )
        validator = pki.validator(trust_root=True, revocation_mode="hard-fail")
        result = validator.validate(pdf)
        assert result.error is None
        assert result.is_signed is True
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.REVOKED
        assert sig.trusted is False
        assert sig.integrity_ok is True
        assert sig.revocation_status == "revoked"
        assert sig.revocation_source is not None
        assert "DSS" in sig.revocation_source
        assert result.all_valid is False
        assert result.all_trusted is False

    def test_mandatory_revocation_without_dss_is_indeterminate(self, pki: PKI):
        pdf = _sign_pdf(pki.tmp_path, cert=pki.leaf_cert, key=pki.leaf_key, chain=pki.chain)
        validator = pki.validator(revocation_mode="hard-fail")
        result = validator.validate(pdf)
        assert result.is_signed is True
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.INDETERMINATE
        assert sig.trusted is False
        assert sig.integrity_ok is False
        assert "revocation" in sig.status_message.lower()
        assert result.all_valid is False
        assert result.all_trusted is False

    def test_unsigned_pdf_all_valid_true_all_trusted_false(self, pki: PKI):
        pdf = _make_pdf(pki.tmp_path / "unsigned.pdf")
        result = pki.validator().validate(pdf)
        assert result.is_signed is False
        assert result.signature_count == 0
        assert result.all_valid is True
        assert result.all_trusted is False
        assert result.document_timestamps == []


class TestTimestampValidation:
    def test_trusted_timestamp_is_reported_and_used(self, pki: PKI):
        tsa_cert, tsa_key = _make_cert(
            "Trusted TSA",
            issuer=pki.root_cert,
            issuer_key=pki.root_key,
            ca=False,
            time_stamping=True,
        )
        fixed_dt = datetime.now(UTC) - timedelta(hours=2)
        timestamper = _make_timestamper(
            tsa_cert, tsa_key, embedded=[pki.root_cert, tsa_cert], fixed_dt=fixed_dt
        )
        pdf = _sign_pdf(
            pki.tmp_path,
            cert=pki.leaf_cert,
            key=pki.leaf_key,
            chain=pki.chain,
            timestamper=timestamper,
        )
        result = pki.validator().validate(pdf)
        assert result.error is None
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.VALID
        assert sig.trusted is True
        assert sig.timestamp_trusted is True
        assert sig.is_timestamp_valid is True
        assert sig.signing_time is not None
        assert abs((sig.signing_time - fixed_dt).total_seconds()) < 2
        assert sig.validation_time is not None
        assert abs((sig.validation_time - sig.signing_time).total_seconds()) < 1
        assert result.all_trusted is True

    def test_untrusted_timestamp_makes_signature_indeterminate(self, pki: PKI):
        untrusted_tsa_cert, untrusted_tsa_key = _make_cert(
            "Untrusted TSA",
            ca=False,
            time_stamping=True,
        )
        timestamper = _make_timestamper(
            untrusted_tsa_cert,
            untrusted_tsa_key,
            embedded=[untrusted_tsa_cert],
            fixed_dt=datetime.now(UTC) - timedelta(minutes=10),
        )
        pdf = _sign_pdf(
            pki.tmp_path,
            cert=pki.leaf_cert,
            key=pki.leaf_key,
            chain=pki.chain,
            timestamper=timestamper,
        )
        result = pki.validator().validate(pdf)
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.INDETERMINATE
        assert sig.trusted is True
        assert sig.integrity_ok is True
        assert sig.timestamp_trusted is False
        assert sig.is_timestamp_valid is False
        assert "timestamp" in sig.status_message.lower()
        assert sig.signing_time is not None  # signer-reported fallback
        assert result.all_valid is False
        assert result.all_trusted is False

    def test_expired_signer_with_trusted_timestamp_and_dss_validates_historically(
        self, tmp_path: Path
    ):
        root_cert, root_key = _make_cert(
            "Historical Root CA", ca=True, not_before_days=-600, not_after_days=1200
        )
        tsa_cert, tsa_key = _make_cert(
            "Historical TSA",
            issuer=root_cert,
            issuer_key=root_key,
            ca=False,
            not_before_days=-600,
            not_after_days=1200,
            time_stamping=True,
        )
        expired_leaf, expired_key = _make_cert(
            "Now Expired Leaf",
            issuer=root_cert,
            issuer_key=root_key,
            ca=False,
            not_before_days=-300,
            not_after_days=-1,
            crl_url="http://crl.example.test/historical.crl",
        )
        ts_time = datetime.now(UTC) - timedelta(days=10)
        timestamper = _make_timestamper(
            tsa_cert, tsa_key, embedded=[root_cert, tsa_cert], fixed_dt=ts_time
        )
        pdf = _sign_pdf(
            tmp_path,
            cert=expired_leaf,
            key=expired_key,
            chain=[root_cert],
            timestamper=timestamper,
        )
        crl = _make_crl(root_cert, root_key, last_update_days=-20, next_update_days=7)
        _add_dss(
            pdf,
            certs=[root_cert, expired_leaf, tsa_cert],
            crls=[crl],
        )
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "missing.pem"]
        root_file = tmp_path / "root.pem"
        root_file.write_bytes(_pem(root_cert))
        store.add_custom_ca(root_file)
        validator = PDFValidator(
            trust_store=store,
            policy=ValidationPolicy(
                use_system_roots=False,
                allow_network=False,
                revocation_mode="hard-fail",
            ),
        )
        result = validator.validate(pdf)
        assert result.error is None
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.VALID
        assert sig.trusted is True
        assert sig.integrity_ok is True
        assert sig.timestamp_trusted is True
        assert sig.validation_time is not None
        assert abs((sig.validation_time - ts_time).total_seconds()) < 2
        assert result.all_valid is True
        assert result.all_trusted is True


class TestDocumentTimestamps:
    def test_pades_lta_reports_document_timestamp_separately(self, pki: PKI):
        tsa_cert, tsa_key = _make_cert(
            "LTA TSA",
            issuer=pki.root_cert,
            issuer_key=pki.root_key,
            ca=False,
            time_stamping=True,
        )
        crl = _make_crl(pki.intermediate_cert, pki.intermediate_key)
        root_crl = _make_crl(pki.root_cert, pki.root_key)
        timestamper = _make_timestamper(
            tsa_cert,
            tsa_key,
            embedded=[pki.root_cert, tsa_cert],
        )
        seed_vc = ValidationContext(
            trust_roots=[_root_asn1(pki.root_cert)],
            other_certs=[_root_asn1(tsa_cert)],
            allow_fetching=False,
            revocation_mode="soft-fail",
            crls=[
                asn1_crl.CertificateList.load(_der(crl)),
                asn1_crl.CertificateList.load(_der(root_crl)),
            ],
        )
        pdf = _sign_pdf(
            pki.tmp_path,
            cert=pki.leaf_cert,
            key=pki.leaf_key,
            chain=pki.chain,
            timestamper=timestamper,
            pades_lta=True,
            lta_validation_context=seed_vc,
        )
        validator = pki.validator()
        result = validator.validate(pdf)
        assert result.error is None
        assert result.is_signed is True
        assert result.signature_count == 1
        assert result.signatures[0].status == SignatureStatus.VALID
        assert result.signatures[0].trusted is True
        assert len(result.document_timestamps) == 1
        ts_info = result.document_timestamps[0]
        assert ts_info.field_name
        assert ts_info.status == SignatureStatus.VALID
        assert ts_info.valid is True
        assert ts_info.intact is True
        assert ts_info.trusted is True
        assert ts_info.signing_time is not None
        assert ts_info.validation_time is not None
        assert result.all_trusted is True
        assert validator.get_signature_count(pdf) == 1


class TestCertOnlyDSSMandatoryRevocation:
    @pytest.mark.parametrize("mode", ["hard-fail", "require"])
    def test_ca_issued_certs_only_dss_is_indeterminate(self, pki: PKI, mode: str):
        pdf = _sign_pdf(pki.tmp_path, cert=pki.leaf_cert, key=pki.leaf_key, chain=pki.chain)
        _add_dss(pdf, certs=[pki.root_cert, pki.intermediate_cert, pki.leaf_cert])
        result = pki.validator(revocation_mode=mode).validate(pdf)
        assert result.error is None
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.INDETERMINATE
        assert sig.trusted is False
        assert sig.integrity_ok is False
        assert "revocation" in sig.status_message.lower()
        assert result.all_valid is False
        assert result.all_trusted is False

    @pytest.mark.parametrize("mode", ["hard-fail", "require"])
    def test_self_signed_certs_only_dss_is_indeterminate(self, tmp_path: Path, mode: str):
        cert, key = _make_cert("Self Signed Certs Only", ca=False)
        pdf = _sign_pdf(tmp_path, cert=cert, key=key, chain=[])
        _add_dss(pdf, certs=[cert])
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "missing.pem"]
        cert_file = tmp_path / "self.pem"
        cert_file.write_bytes(_pem(cert))
        store.add_trusted_certificate(cert_file)
        validator = PDFValidator(
            trust_store=store,
            policy=ValidationPolicy(
                use_system_roots=False,
                allow_network=False,
                revocation_mode=mode,  # type: ignore[arg-type]
            ),
        )
        result = validator.validate(pdf)
        assert result.error is None
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.INDETERMINATE
        assert sig.trusted is False
        assert "revocation" in sig.status_message.lower()
        assert result.all_trusted is False


class TestCorruptDSSHandling:
    def test_corrupt_dss_reports_unknown_with_trust_problem(self, tmp_path: Path):
        from pyhanko.pdf_utils.generic import (
            ArrayObject,
            DictionaryObject,
            NameObject,
            StreamObject,
        )

        root_cert, root_key = _make_cert("Corrupt DSS Root CA", ca=True)
        leaf_cert, leaf_key = _make_cert(
            "Corrupt DSS Leaf",
            issuer=root_cert,
            issuer_key=root_key,
            ca=False,
        )
        source = _make_pdf(tmp_path / "corrupt_source.pdf")
        with open(source, "r+b") as stream:
            writer = IncrementalPdfFileWriter(stream)
            bad_stream = StreamObject({}, stream_data=b"not-a-certificate")
            bad_ref = writer.add_object(bad_stream)
            writer.root[NameObject("/DSS")] = DictionaryObject(
                {NameObject("/Certs"): ArrayObject([bad_ref])}
            )
            writer.update_root()
            writer.write_in_place()
        signer = _write_signer_material(tmp_path, leaf_cert, leaf_key, [root_cert])
        pdf = tmp_path / "signed_corrupt_dss.pdf"
        with open(source, "rb") as inf:
            writer = IncrementalPdfFileWriter(inf)
            output = signers.sign_pdf(
                writer,
                signers.PdfSignatureMetadata(field_name="Signature1"),
                signer=signer,
                new_field_spec=SigFieldSpec(sig_field_name="Signature1"),
            )
            pdf.write_bytes(output.getbuffer())
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [tmp_path / "missing.pem"]
        root_file = tmp_path / "root.pem"
        root_file.write_bytes(_pem(root_cert))
        store.add_custom_ca(root_file)
        validator = PDFValidator(
            trust_store=store,
            policy=ValidationPolicy(use_system_roots=False, allow_network=False),
        )
        result = validator.validate(pdf)
        assert result.error is None
        assert result.is_signed is True
        sig = result.signatures[0]
        assert sig.status == SignatureStatus.UNKNOWN
        assert sig.trust_problem == "DSS_PARSE_ERROR"
        assert sig.trusted is False
        assert "DSS" in sig.status_message


class TestTrustIssuerIntegration:
    def test_self_signed_trust_issuer_becomes_valid_and_persists(self, tmp_path: Path):
        from pdfsigner.core.certificate.trust_actions import (
            issuer_candidate_for_signature,
            trust_issuer,
        )

        cert, key = _make_cert("Self Signed Trust Issuer", ca=False)
        pdf = _sign_pdf(tmp_path, cert=cert, key=key, chain=[])
        cas_dir = tmp_path / "trusted_cas"
        store = TrustStore(custom_ca_dir=cas_dir)
        store._system_ca_paths = [tmp_path / "missing.pem"]
        validator = PDFValidator(
            trust_store=store,
            policy=ValidationPolicy(use_system_roots=False, allow_network=False),
        )
        before = validator.validate(pdf)
        assert before.signatures[0].status == SignatureStatus.INTACT_UNTRUSTED
        assert before.all_trusted is False

        candidate = issuer_candidate_for_signature(
            before.signatures[0], pdf_path=pdf
        )
        assert candidate is not None
        assert candidate.serial_number == cert.serial_number
        stored = trust_issuer(candidate, store)
        assert stored.serial_number == cert.serial_number
        assert store.custom_count == 1

        after = validator.validate(pdf)
        assert after.signatures[0].status == SignatureStatus.VALID
        assert after.signatures[0].trusted is True
        assert after.all_valid is True
        assert after.all_trusted is True

        reloaded = TrustStore(custom_ca_dir=cas_dir)
        reloaded._system_ca_paths = [tmp_path / "missing.pem"]
        reloaded_result = PDFValidator(
            trust_store=reloaded,
            policy=ValidationPolicy(use_system_roots=False, allow_network=False),
        ).validate(pdf)
        assert reloaded_result.all_trusted is True

    def test_ca_issued_chain_trust_issuer_trusts_root_anchor(self, pki: PKI):
        from pdfsigner.core.certificate.trust_actions import (
            issuer_candidate_for_signature,
            trust_issuer,
        )

        pdf = _sign_pdf(
            pki.tmp_path,
            cert=pki.leaf_cert,
            key=pki.leaf_key,
            chain=pki.chain,
        )
        store = pki.trust_store()
        validator = PDFValidator(trust_store=store, policy=pki.offline_policy())
        before = validator.validate(pdf)
        assert before.signatures[0].status == SignatureStatus.INTACT_UNTRUSTED
        assert before.signatures[0].trusted is False

        candidate = issuer_candidate_for_signature(
            before.signatures[0], pdf_path=pdf
        )
        assert candidate is not None
        assert candidate.serial_number == pki.root_cert.serial_number
        assert candidate.serial_number != pki.leaf_cert.serial_number
        trust_issuer(candidate, store)
        assert store.custom_count == 1

        after = validator.validate(pdf)
        assert after.signatures[0].status == SignatureStatus.VALID
        assert after.signatures[0].trusted is True
        assert after.signatures[0].trust_anchor is not None
        assert "Test Root CA" in after.signatures[0].trust_anchor
        assert after.all_trusted is True

    def test_validation_result_candidate_uses_embedded_pdf_chain(self, pki: PKI):
        from pdfsigner.core.certificate.trust_actions import (
            issuer_candidate_for_signature,
        )

        pdf = _sign_pdf(
            pki.tmp_path,
            cert=pki.leaf_cert,
            key=pki.leaf_key,
            chain=pki.chain,
        )
        result = PDFValidator(
            trust_store=pki.trust_store(), policy=pki.offline_policy()
        ).validate(pdf)
        candidate = issuer_candidate_for_signature(result, pdf_path=pdf)
        assert candidate is not None
        assert candidate.serial_number == pki.root_cert.serial_number
