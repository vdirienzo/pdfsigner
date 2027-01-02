"""Real offline PAdES level coverage tests.

Generates a disposable PKI and real signed PDFs, then validates that PAdES
format levels are earned per signature through VRI evidence, complete
revocation information and DocTimeStamp revision coverage.
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from asn1crypto import cms
from asn1crypto import crl as asn1_crl
from asn1crypto import keys as asn1_keys
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509 import ocsp
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import PdfTimeStamper, signers
from pyhanko.sign.fields import SigFieldSpec, SigSeedSubFilter
from pyhanko.sign.timestamps.dummy_client import DummyTimeStamper
from pyhanko.sign.validation.dss import DocumentSecurityStore
from pyhanko_certvalidator.registry import SimpleCertificateStore

from pdfsigner.core.certificate.trust_store import TrustStore
from pdfsigner.core.reports.report_generator import ValidationReportGenerator
from pdfsigner.core.signer.dss_manager import DSSManager, ValidationInfo
from pdfsigner.core.validator.pdf_validator import PAdESLevel, PDFValidator, SignatureStatus
from pdfsigner.core.validator.validation_context import ValidationPolicy
from pdfsigner.core.validator.validation_report import generate_eidas_report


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
    ocsp_signing: bool = False,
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
    extended_usages = []
    if time_stamping:
        extended_usages.append(ExtendedKeyUsageOID.TIME_STAMPING)
    if ocsp_signing:
        extended_usages.append(ExtendedKeyUsageOID.OCSP_SIGNING)
    if extended_usages:
        builder = builder.add_extension(
            x509.ExtendedKeyUsage(extended_usages),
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
) -> bytes:
    now = datetime.now(UTC)
    builder = (
        x509.CertificateRevocationListBuilder()
        .issuer_name(issuer_cert.subject)
        .last_update(now - timedelta(days=1))
        .next_update(now + timedelta(days=7))
    )
    if revoked_serial is not None:
        builder = builder.add_revoked_certificate(
            x509.RevokedCertificateBuilder()
            .serial_number(revoked_serial)
            .revocation_date(now - timedelta(days=2))
            .build()
        )
    return builder.sign(issuer_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)


def _make_ocsp(
    cert: x509.Certificate,
    issuer_cert: x509.Certificate,
    issuer_key,
    *,
    responder_cert: x509.Certificate | None = None,
    signer_key=None,
    embedded_certs: list[x509.Certificate] | None = None,
) -> bytes:
    now = datetime.now(UTC)
    responder_target = responder_cert or issuer_cert
    builder = ocsp.OCSPResponseBuilder().add_response(
        cert=cert,
        issuer=issuer_cert,
        algorithm=hashes.SHA256(),
        cert_status=ocsp.OCSPCertStatus.GOOD,
        this_update=now - timedelta(minutes=5),
        next_update=now + timedelta(days=7),
        revocation_time=None,
        revocation_reason=None,
    )
    builder = builder.responder_id(
        ocsp.OCSPResponderEncoding.HASH,
        responder_target,
    )
    if embedded_certs:
        builder = builder.certificates(embedded_certs)
    response = builder.sign(signer_key or issuer_key, hashes.SHA256())
    return response.public_bytes(serialization.Encoding.DER)


class _TamperedTimeStamper(DummyTimeStamper):
    """Dummy TSA that corrupts the returned timestamp token signature."""

    async def async_timestamp(self, message_digest, md_algorithm, **kwargs):
        token = await super().async_timestamp(message_digest, md_algorithm, **kwargs)
        data = bytearray(token.dump())
        data[-1] ^= 0x01
        return cms.ContentInfo.load(bytes(data))


def _make_ocsp_by_hash(
    *,
    issuer_name_hash: bytes,
    issuer_key_hash: bytes,
    serial_number: int,
    responder_cert: x509.Certificate,
    signer_key,
    embedded_certs: list[x509.Certificate] | None = None,
) -> bytes:
    now = datetime.now(UTC)
    builder = ocsp.OCSPResponseBuilder().add_response_by_hash(
        issuer_name_hash=issuer_name_hash,
        issuer_key_hash=issuer_key_hash,
        serial_number=serial_number,
        algorithm=hashes.SHA256(),
        cert_status=ocsp.OCSPCertStatus.GOOD,
        this_update=now - timedelta(minutes=5),
        next_update=now + timedelta(days=7),
        revocation_time=None,
        revocation_reason=None,
    )
    builder = builder.responder_id(ocsp.OCSPResponderEncoding.HASH, responder_cert)
    if embedded_certs:
        builder = builder.certificates(embedded_certs)
    response = builder.sign(signer_key, hashes.SHA256())
    return response.public_bytes(serialization.Encoding.DER)


def _ocsp_issuer_hashes(pki: PKI) -> tuple[bytes, bytes]:
    name_hash = hashlib.sha256(pki.intermediate_cert.subject.public_bytes()).digest()
    public_key_der = pki.intermediate_cert.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.PKCS1,
    )
    key_hash = hashlib.sha256(public_key_der).digest()
    return name_hash, key_hash


def _authorized_ocsp_responder(pki: PKI) -> tuple[x509.Certificate, object]:
    return _make_cert(
        "PAdES OCSP Responder",
        issuer=pki.intermediate_cert,
        issuer_key=pki.intermediate_key,
        ca=False,
        ocsp_signing=True,
    )


def _make_timestamper(
    pki: PKI,
    *,
    tamper_token: bool = False,
) -> DummyTimeStamper:
    tsa_asn1 = asn1_x509.Certificate.load(_der(pki.tsa_cert))
    tsa_key_asn1 = asn1_keys.PrivateKeyInfo.load(
        pki.tsa_key.private_bytes(
            serialization.Encoding.DER,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    embedded = [
        asn1_x509.Certificate.load(_der(cert))
        for cert in (pki.root_cert, pki.intermediate_cert, pki.tsa_cert)
    ]
    cls = _TamperedTimeStamper if tamper_token else DummyTimeStamper
    return cls(
        tsa_asn1,
        tsa_key_asn1,
        certs_to_embed=SimpleCertificateStore.from_certs(embedded),
        fixed_dt=datetime.now(UTC),
    )


@dataclass
class PKI:
    root_cert: x509.Certificate
    root_key: object
    intermediate_cert: x509.Certificate
    intermediate_key: object
    leaf_cert: x509.Certificate
    leaf_key: object
    tsa_cert: x509.Certificate
    tsa_key: object
    signer: signers.SimpleSigner
    leaf_only_signer: signers.SimpleSigner
    base_dir: Path

    @property
    def chain_ders(self) -> list[bytes]:
        return [
            _der(self.leaf_cert),
            _der(self.intermediate_cert),
            _der(self.root_cert),
        ]

    def crl_revinfo(self) -> list[bytes]:
        return [
            _make_crl(self.intermediate_cert, self.intermediate_key),
            _make_crl(self.root_cert, self.root_key),
        ]

    def ocsp_revinfo(self) -> list[bytes]:
        return [
            _make_ocsp(self.leaf_cert, self.intermediate_cert, self.intermediate_key),
            _make_ocsp(self.intermediate_cert, self.root_cert, self.root_key),
        ]

    def timestamper(self) -> DummyTimeStamper:
        return _make_timestamper(self)

    def trust_store(self, *, trusted: bool = True) -> TrustStore:
        cas_dir = self.base_dir / ("trusted_cas" if trusted else "untrusted_cas")
        store = TrustStore(custom_ca_dir=cas_dir)
        store._system_ca_paths = [self.base_dir / "missing-system-bundle.pem"]
        if trusted:
            root_file = self.base_dir / "root-ca.pem"
            if not root_file.exists():
                root_file.write_bytes(_pem(self.root_cert))
            store.add_custom_ca(root_file)
        return store

    def validator(self, *, trusted: bool = True) -> PDFValidator:
        return PDFValidator(
            trust_store=self.trust_store(trusted=trusted),
            policy=ValidationPolicy(use_system_roots=False, allow_network=False),
        )


@pytest.fixture(scope="module")
def pki(tmp_path_factory: pytest.TempPathFactory) -> PKI:
    base = tmp_path_factory.mktemp("pades_pki")
    root_cert, root_key = _make_cert("PAdES Root CA", ca=True)
    intermediate_cert, intermediate_key = _make_cert(
        "PAdES Intermediate CA",
        issuer=root_cert,
        issuer_key=root_key,
        ca=True,
    )
    leaf_cert, leaf_key = _make_cert(
        "PAdES Signer",
        issuer=intermediate_cert,
        issuer_key=intermediate_key,
        ca=False,
    )
    tsa_cert, tsa_key = _make_cert(
        "PAdES TSA",
        issuer=root_cert,
        issuer_key=root_key,
        ca=False,
        time_stamping=True,
    )
    key_path = base / "signer-key.pem"
    cert_path = base / "signer-cert.pem"
    chain_path = base / "signer-chain.pem"
    key_path.write_bytes(
        leaf_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(_pem(leaf_cert))
    chain_path.write_bytes(b"\n".join(_pem(c) for c in (root_cert, intermediate_cert)))
    signer = signers.SimpleSigner.load(
        key_file=str(key_path),
        cert_file=str(cert_path),
        ca_chain_files=(str(chain_path),),
        key_passphrase=None,
    )
    leaf_only_signer = signers.SimpleSigner.load(
        key_file=str(key_path),
        cert_file=str(cert_path),
        ca_chain_files=None,
        key_passphrase=None,
    )
    return PKI(
        root_cert=root_cert,
        root_key=root_key,
        intermediate_cert=intermediate_cert,
        intermediate_key=intermediate_key,
        leaf_cert=leaf_cert,
        leaf_key=leaf_key,
        tsa_cert=tsa_cert,
        tsa_key=tsa_key,
        signer=signer,
        leaf_only_signer=leaf_only_signer,
        base_dir=base,
    )


def _make_pdf(path: Path, text: str = "PAdES coverage test") -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=500)
        page.insert_text((40, 60), text)
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _sign_new(
    pki: PKI,
    directory: Path,
    *,
    with_timestamp: bool = True,
    field_name: str = "Signature1",
    signer: signers.SimpleSigner | None = None,
    timestamper: DummyTimeStamper | None = None,
) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    source = _make_pdf(directory / "source.pdf")
    output = directory / "signed.pdf"
    if timestamper is None and with_timestamp:
        timestamper = pki.timestamper()
    with open(source, "rb") as inf:
        writer = IncrementalPdfFileWriter(inf)
        result = signers.sign_pdf(
            writer,
            signers.PdfSignatureMetadata(
                field_name=field_name,
                subfilter=SigSeedSubFilter.PADES,
            ),
            signer=signer or pki.signer,
            timestamper=timestamper,
            new_field_spec=SigFieldSpec(sig_field_name=field_name),
        )
        output.write_bytes(result.getbuffer())
    return output


def _sign_existing(
    pki: PKI,
    input_path: Path,
    output_path: Path,
    *,
    field_name: str,
    with_timestamp: bool = True,
) -> Path:
    with open(input_path, "rb") as inf:
        writer = IncrementalPdfFileWriter(inf)
        result = signers.sign_pdf(
            writer,
            signers.PdfSignatureMetadata(
                field_name=field_name,
                subfilter=SigSeedSubFilter.PADES,
            ),
            signer=pki.signer,
            timestamper=pki.timestamper() if with_timestamp else None,
            new_field_spec=SigFieldSpec(sig_field_name=field_name),
        )
        output_path.write_bytes(result.getbuffer())
    return output_path


def _validation_info(
    pki: PKI,
    *,
    revocation: str = "crl",
    include_certs: bool = True,
    include_revinfo: bool = True,
) -> ValidationInfo:
    crls: list[bytes] = []
    ocsps: list[bytes] = []
    if include_revinfo:
        if revocation == "crl":
            crls = pki.crl_revinfo()
        elif revocation == "ocsp":
            ocsps = pki.ocsp_revinfo()
        else:
            raise ValueError(f"Unknown revocation mode: {revocation}")
    return ValidationInfo(
        ocsp_responses=ocsps,
        crls=crls,
        certificates=pki.chain_ders if include_certs else [],
    )


def _latest_signature_contents(pdf_path: Path) -> bytes:
    with open(pdf_path, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        return bytes(reader.embedded_regular_signatures[-1].pkcs7_content)


def _embed_dss_vri(
    pki: PKI,
    pdf_path: Path,
    *,
    revocation: str = "crl",
    include_certs: bool = True,
    include_revinfo: bool = True,
    sig_contents: bytes | str | None = None,
) -> None:
    validation_info = _validation_info(
        pki,
        revocation=revocation,
        include_certs=include_certs,
        include_revinfo=include_revinfo,
    )
    DSSManager().embed_dss(pdf_path, validation_info, sig_contents=sig_contents)


def _embed_validation_info(pdf_path: Path, validation_info: ValidationInfo) -> None:
    DSSManager().embed_dss(pdf_path, validation_info)


def _add_dss_without_vri(pki: PKI, pdf_path: Path) -> None:
    certs_asn1 = [asn1_x509.Certificate.load(der) for der in pki.chain_ders]
    crls_asn1 = [asn1_crl.CertificateList.load(crl) for crl in pki.crl_revinfo()]
    with open(pdf_path, "r+b") as stream:
        DocumentSecurityStore.add_dss(
            output_stream=stream,
            sig_contents=None,
            certs=certs_asn1,
            crls=crls_asn1,
            force_write=True,
            strict=False,
        )


def _add_dss_for_foreign_signature(pki: PKI, pdf_path: Path) -> None:
    certs_asn1 = [asn1_x509.Certificate.load(der) for der in pki.chain_ders]
    crls_asn1 = [asn1_crl.CertificateList.load(crl) for crl in pki.crl_revinfo()]
    with open(pdf_path, "r+b") as stream:
        DocumentSecurityStore.add_dss(
            output_stream=stream,
            sig_contents=b"foreign-signature-contents",
            certs=certs_asn1,
            crls=crls_asn1,
            force_write=True,
            strict=False,
        )


def _add_doc_timestamp(pki: PKI, pdf_path: Path) -> None:
    with open(pdf_path, "r+b") as stream:
        writer = IncrementalPdfFileWriter(stream, strict=False)
        PdfTimeStamper(pki.timestamper()).timestamp_pdf(
            writer,
            "sha256",
            in_place=True,
        )


def _tamper_doc_timestamp(pdf_path: Path, output_path: Path) -> None:
    with open(pdf_path, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        timestamps = list(reader.embedded_timestamp_signatures)
        assert timestamps
        byte_range = list(timestamps[-1].byte_range)
    data = bytearray(pdf_path.read_bytes())
    position = int(byte_range[1]) + 100
    data[position] = ord("0") if data[position] != ord("0") else ord("1")
    output_path.write_bytes(bytes(data))


def _tamper_signature(pdf_path: Path, output_path: Path) -> None:
    doc = fitz.open(pdf_path)
    try:
        doc[0].insert_text((40, 120), "TAMPERED")
        doc.save(str(output_path), incremental=False)
    finally:
        doc.close()


def _corrupt_signature_contents(pdf_path: Path, output_path: Path) -> None:
    with open(pdf_path, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        byte_range = list(reader.embedded_regular_signatures[0].byte_range)
    data = bytearray(pdf_path.read_bytes())
    start = int(byte_range[1])
    end = int(byte_range[2])
    assert data[start : start + 1] == b"<"
    assert data[end - 1 : end] == b">"
    for index in range(start + 1, end - 1):
        data[index] = ord("0")
    output_path.write_bytes(bytes(data))


def test_b_b_signature_is_basic_level(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "bb", with_timestamp=False)
    result = pki.validator().validate(pdf)
    assert result.error is None
    sig = result.signatures[0]
    ltv = sig.ltv_info
    assert ltv is not None
    assert ltv.pades_level == PAdESLevel.B_B
    assert ltv.has_vri_for_signature is False
    assert ltv.has_complete_revinfo is False
    assert ltv.archive_timestamp_valid is False
    assert ltv.archive_timestamp_covers_dss is False
    assert ltv.reasons


def test_b_t_trusted_timestamp_is_b_t(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "bt", with_timestamp=True)
    result = pki.validator().validate(pdf)
    sig = result.signatures[0]
    assert sig.status == SignatureStatus.VALID
    assert sig.timestamp_trusted is True
    ltv = sig.ltv_info
    assert ltv is not None
    assert ltv.pades_level == PAdESLevel.B_T
    assert ltv.has_vri_for_signature is False
    assert any("timestamp" in reason.lower() for reason in ltv.reasons)


def test_trust_is_separate_from_format_level(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "untrusted", with_timestamp=True)
    result = pki.validator(trusted=False).validate(pdf)
    sig = result.signatures[0]
    assert sig.trusted is False
    assert sig.timestamp_trusted is False
    assert sig.ltv_info is not None
    assert sig.ltv_info.pades_level == PAdESLevel.B_T


@pytest.mark.parametrize("revocation", ["crl", "ocsp"])
def test_b_lt_with_vri_and_complete_revinfo(pki: PKI, tmp_path: Path, revocation: str):
    pdf = _sign_new(pki, tmp_path / f"blt_{revocation}", with_timestamp=True)
    _embed_dss_vri(pki, pdf, revocation=revocation)
    result = pki.validator().validate(pdf)
    assert result.error is None
    sig = result.signatures[0]
    ltv = sig.ltv_info
    assert ltv is not None
    assert ltv.pades_level == PAdESLevel.B_LT
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is True
    assert ltv.archive_timestamp_valid is False
    assert ltv.archive_timestamp_covers_dss is False
    assert any("vri" in reason.lower() for reason in ltv.reasons)
    assert any("revocation" in reason.lower() for reason in ltv.reasons)


def test_b_lta_doc_timestamp_after_dss(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "blta", with_timestamp=True)
    _embed_dss_vri(pki, pdf)
    _add_doc_timestamp(pki, pdf)
    result = pki.validator().validate(pdf)
    assert result.error is None
    sig = result.signatures[0]
    ltv = sig.ltv_info
    assert ltv is not None
    assert ltv.pades_level == PAdESLevel.B_LTA
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is True
    assert ltv.archive_timestamp_valid is True
    assert ltv.archive_timestamp_covers_dss is True
    assert len(result.document_timestamps) == 1
    assert result.document_timestamps[0].status == SignatureStatus.VALID
    assert any("covers the dss revision" in reason.lower() for reason in ltv.reasons)


def test_dss_manager_explicit_sig_contents_builds_matching_vri(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "explicit_vri", with_timestamp=True)
    sig_contents = _latest_signature_contents(pdf)
    _embed_dss_vri(pki, pdf, sig_contents=sig_contents)
    with open(pdf, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        vri = reader.root["/DSS"]["/VRI"]
        expected = DocumentSecurityStore.sig_content_identifier(sig_contents)
        assert expected in vri
        assert expected in list(vri.keys())
    result = pki.validator().validate(pdf)
    assert result.signatures[0].ltv_info.pades_level == PAdESLevel.B_LT


@pytest.mark.parametrize("uppercase", [False, True])
def test_dss_manager_string_sig_contents_builds_vri(pki: PKI, tmp_path: Path, uppercase: bool):
    pdf = _sign_new(pki, tmp_path / f"string_vri_{uppercase}", with_timestamp=True)
    sig_contents = _latest_signature_contents(pdf)
    hex_contents = sig_contents.hex()
    value = hex_contents.upper() if uppercase else hex_contents
    _embed_dss_vri(pki, pdf, sig_contents=value)
    expected_id = DocumentSecurityStore.sig_content_identifier(hex_contents.upper().encode("ascii"))
    with open(pdf, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        vri = reader.root["/DSS"]["/VRI"]
        assert expected_id in vri
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_vri_for_signature is True
    assert ltv.pades_level == PAdESLevel.B_LT


def test_dss_without_vri_not_b_lt(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "no_vri", with_timestamp=True)
    _add_dss_without_vri(pki, pdf)
    result = pki.validator().validate(pdf)
    sig = result.signatures[0]
    ltv = sig.ltv_info
    assert ltv is not None
    assert ltv.has_dss is True
    assert ltv.has_vri_for_signature is False
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)
    assert any("vri" in reason.lower() for reason in ltv.reasons)


def test_certs_only_dss_not_b_lt(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "certs_only", with_timestamp=True)
    _embed_dss_vri(pki, pdf, include_revinfo=False)
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_dss is True
    assert ltv.has_complete_revinfo is False
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)
    assert any("revocation" in reason.lower() for reason in ltv.reasons)


def test_dss_for_another_signature_not_b_lt(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "other_sig", with_timestamp=True)
    _add_dss_for_foreign_signature(pki, pdf)
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_dss is True
    assert ltv.has_vri_for_signature is False
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)


def test_doc_timestamp_before_signature_not_b_lta(pki: PKI, tmp_path: Path):
    directory = tmp_path / "ts_before"
    directory.mkdir()
    source = _make_pdf(directory / "source.pdf")
    ts_first = directory / "ts_first.pdf"
    with open(source, "rb") as inf, open(ts_first, "wb") as outf:
        writer = IncrementalPdfFileWriter(inf)
        PdfTimeStamper(pki.timestamper()).timestamp_pdf(
            writer,
            "sha256",
            output=outf,
        )
    pdf = _sign_existing(
        pki,
        ts_first,
        directory / "signed_after_ts.pdf",
        field_name="Signature1",
        with_timestamp=True,
    )
    _embed_dss_vri(pki, pdf)
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.archive_timestamp_valid is False
    assert ltv.archive_timestamp_covers_dss is False
    assert ltv.pades_level != PAdESLevel.B_LTA
    assert any(
        "predates" in reason.lower() or "timestamp" in reason.lower() for reason in ltv.reasons
    )


def test_invalid_doc_timestamp_not_b_lta(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "invalid_ts", with_timestamp=True)
    _embed_dss_vri(pki, pdf)
    _add_doc_timestamp(pki, pdf)
    tampered = tmp_path / "tampered_ts.pdf"
    _tamper_doc_timestamp(pdf, tampered)
    result = pki.validator().validate(tampered)
    assert result.signatures
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.archive_timestamp_valid is False
    assert ltv.archive_timestamp_covers_dss is False
    assert ltv.pades_level != PAdESLevel.B_LTA
    assert any("invalid" in reason.lower() for reason in ltv.reasons)


def test_dss_added_after_doc_timestamp_not_b_lta(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "dss_after_ts", with_timestamp=True)
    _add_doc_timestamp(pki, pdf)
    _embed_dss_vri(pki, pdf)
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.archive_timestamp_covers_dss is False
    assert ltv.pades_level != PAdESLevel.B_LTA
    assert ltv.pades_level == PAdESLevel.B_LT
    assert any("does not cover" in reason.lower() for reason in ltv.reasons)


def test_tampered_signature_assesses_unknown(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "tampered", with_timestamp=True)
    _embed_dss_vri(pki, pdf)
    tampered = tmp_path / "tampered_sig.pdf"
    _tamper_signature(pdf, tampered)
    result = pki.validator().validate(tampered)
    assert result.signatures
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.pades_level == PAdESLevel.UNKNOWN
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)
    assert any("unknown" in reason.lower() or "invalid" in reason.lower() for reason in ltv.reasons)


def test_multi_signature_assesses_each_revision_independently(pki: PKI, tmp_path: Path):
    directory = tmp_path / "multi"
    directory.mkdir()
    source = _make_pdf(directory / "source.pdf")
    first = _sign_existing(
        pki,
        source,
        directory / "signed1.pdf",
        field_name="Signature1",
        with_timestamp=False,
    )
    second = _sign_existing(
        pki,
        first,
        directory / "signed2.pdf",
        field_name="Signature2",
        with_timestamp=True,
    )
    _embed_dss_vri(pki, second)
    _add_doc_timestamp(pki, second)
    result = pki.validator().validate(second)
    assert result.error is None
    by_name = {sig.field_name: sig for sig in result.signatures}
    assert set(by_name) == {"Signature1", "Signature2"}
    first_ltv = by_name["Signature1"].ltv_info
    second_ltv = by_name["Signature2"].ltv_info
    assert first_ltv is not None and second_ltv is not None
    assert first_ltv.has_vri_for_signature is False
    assert first_ltv.pades_level == PAdESLevel.B_B
    assert second_ltv.has_vri_for_signature is True
    assert second_ltv.pades_level == PAdESLevel.B_LTA
    assert first_ltv.pades_level != second_ltv.pades_level


def test_assess_pades_level_direct_call_with_status_enum(pki: PKI, tmp_path: Path):
    from pdfsigner.core.validator.pades_assessment import assess_pades_level

    pdf = _sign_new(pki, tmp_path / "direct", with_timestamp=True)
    with open(pdf, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        sig = reader.embedded_regular_signatures[0]
        info = assess_pades_level(
            pdf,
            reader,
            sig,
            status=SignatureStatus.VALID,
            doc_timestamps=[],
        )
    assert info.pades_level == PAdESLevel.B_T
    assert info.has_vri_for_signature is False


def test_b_lt_without_signature_timestamp_stays_b_b(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "no_ts_vri", with_timestamp=False)
    _embed_dss_vri(pki, pdf)
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is True
    assert ltv.pades_level == PAdESLevel.B_B
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)
    assert any("timestamp" in reason.lower() for reason in ltv.reasons)


def test_b_lt_with_invalid_timestamp_status_stays_b_b(pki: PKI, tmp_path: Path):
    from pdfsigner.core.validator.pades_assessment import assess_pades_level

    pdf = _sign_new(pki, tmp_path / "invalid_ts_status", with_timestamp=True)
    _embed_dss_vri(pki, pdf)
    with open(pdf, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        sig = reader.embedded_regular_signatures[0]
        status = SimpleNamespace(
            intact=True,
            valid=True,
            docmdp_ok=True,
            seed_value_ok=True,
            timestamp_validity=SimpleNamespace(valid=True, intact=False, trusted=True),
        )
        info = assess_pades_level(
            pdf,
            reader,
            sig,
            status=status,
            doc_timestamps=[],
        )
    assert info.has_vri_for_signature is True
    assert info.has_complete_revinfo is True
    assert info.pades_level == PAdESLevel.B_B
    assert any("timestamp" in reason.lower() for reason in info.reasons)


def test_b_lt_with_tampered_attached_timestamp_stays_b_b(pki: PKI, tmp_path: Path):
    pdf = _sign_new(
        pki,
        tmp_path / "tampered_attached_ts",
        with_timestamp=True,
        timestamper=_make_timestamper(pki, tamper_token=True),
    )
    _embed_dss_vri(pki, pdf)
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is True
    assert ltv.pades_level == PAdESLevel.B_B
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)
    assert any("timestamp" in reason.lower() for reason in ltv.reasons)


def test_b_lt_rejects_signer_signed_ocsp(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "forged_signer_ocsp", with_timestamp=True)
    forged_leaf = _make_ocsp(
        pki.leaf_cert,
        pki.intermediate_cert,
        pki.leaf_key,
        responder_cert=pki.leaf_cert,
        signer_key=pki.leaf_key,
    )
    valid_intermediate = _make_ocsp(
        pki.intermediate_cert,
        pki.root_cert,
        pki.root_key,
    )
    _embed_validation_info(
        pdf,
        ValidationInfo(
            ocsp_responses=[forged_leaf, valid_intermediate],
            crls=[],
            certificates=pki.chain_ders,
        ),
    )
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is False
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)


def test_b_lt_rejects_ocsp_with_wrong_issuer_certid(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "wrong_issuer_ocsp", with_timestamp=True)
    forged_leaf = _make_ocsp(
        pki.leaf_cert,
        pki.root_cert,
        pki.root_key,
        responder_cert=pki.root_cert,
        signer_key=pki.root_key,
    )
    valid_intermediate = _make_ocsp(
        pki.intermediate_cert,
        pki.root_cert,
        pki.root_key,
    )
    _embed_validation_info(
        pdf,
        ValidationInfo(
            ocsp_responses=[forged_leaf, valid_intermediate],
            crls=[],
            certificates=pki.chain_ders,
        ),
    )
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is False
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)


def test_b_lt_accepts_authorized_delegated_ocsp_responder(pki: PKI, tmp_path: Path):
    delegated_cert, delegated_key = _authorized_ocsp_responder(pki)
    pdf = _sign_new(pki, tmp_path / "delegated_ocsp", with_timestamp=True)
    delegated_leaf = _make_ocsp(
        pki.leaf_cert,
        pki.intermediate_cert,
        pki.intermediate_key,
        responder_cert=delegated_cert,
        signer_key=delegated_key,
        embedded_certs=[delegated_cert],
    )
    valid_intermediate = _make_ocsp(
        pki.intermediate_cert,
        pki.root_cert,
        pki.root_key,
    )
    _embed_validation_info(
        pdf,
        ValidationInfo(
            ocsp_responses=[delegated_leaf, valid_intermediate],
            crls=[],
            certificates=pki.chain_ders,
        ),
    )
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is True
    assert ltv.pades_level == PAdESLevel.B_LT


def test_b_lt_accepts_authorized_responder_with_correct_hashes(pki: PKI, tmp_path: Path):
    responder_cert, responder_key = _authorized_ocsp_responder(pki)
    name_hash, key_hash = _ocsp_issuer_hashes(pki)
    good_leaf = _make_ocsp_by_hash(
        issuer_name_hash=name_hash,
        issuer_key_hash=key_hash,
        serial_number=pki.leaf_cert.serial_number,
        responder_cert=responder_cert,
        signer_key=responder_key,
        embedded_certs=[responder_cert],
    )
    valid_intermediate = _make_ocsp(
        pki.intermediate_cert,
        pki.root_cert,
        pki.root_key,
    )
    pdf = _sign_new(
        pki,
        tmp_path / "responder_correct_hashes",
        with_timestamp=True,
    )
    _embed_validation_info(
        pdf,
        ValidationInfo(
            ocsp_responses=[good_leaf, valid_intermediate],
            crls=[],
            certificates=pki.chain_ders,
        ),
    )
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is True
    assert ltv.pades_level == PAdESLevel.B_LT


@pytest.mark.parametrize("mismatch", ["issuer_name", "issuer_key", "serial"])
def test_b_lt_rejects_authorized_ocsp_responder_with_bad_certid(
    pki: PKI, tmp_path: Path, mismatch: str
):
    responder_cert, responder_key = _authorized_ocsp_responder(pki)
    name_hash, key_hash = _ocsp_issuer_hashes(pki)
    serial = pki.leaf_cert.serial_number
    if mismatch == "issuer_name":
        name_hash = bytes([name_hash[0] ^ 0xFF]) + name_hash[1:]
    elif mismatch == "issuer_key":
        key_hash = bytes([key_hash[0] ^ 0xFF]) + key_hash[1:]
    else:
        serial += 1
    forged_leaf = _make_ocsp_by_hash(
        issuer_name_hash=name_hash,
        issuer_key_hash=key_hash,
        serial_number=serial,
        responder_cert=responder_cert,
        signer_key=responder_key,
        embedded_certs=[responder_cert],
    )
    valid_intermediate = _make_ocsp(
        pki.intermediate_cert,
        pki.root_cert,
        pki.root_key,
    )
    pdf = _sign_new(pki, tmp_path / f"bad_certid_{mismatch}", with_timestamp=True)
    _embed_validation_info(
        pdf,
        ValidationInfo(
            ocsp_responses=[forged_leaf, valid_intermediate],
            crls=[],
            certificates=pki.chain_ders,
        ),
    )
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is False
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)


def test_b_lt_rejects_forged_delegated_responder_key_mismatch(pki: PKI, tmp_path: Path):
    attacker_key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.now(UTC)
    forged_responder = (
        x509.CertificateBuilder()
        .subject_name(_name("PAdES Forged OCSP Responder"))
        .issuer_name(pki.intermediate_cert.subject)
        .public_key(attacker_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.OCSP_SIGNING]),
            critical=False,
        )
        .sign(attacker_key, hashes.SHA256())
    )
    forged_leaf = _make_ocsp(
        pki.leaf_cert,
        pki.intermediate_cert,
        pki.intermediate_key,
        responder_cert=forged_responder,
        signer_key=attacker_key,
        embedded_certs=[forged_responder],
    )
    valid_intermediate = _make_ocsp(
        pki.intermediate_cert,
        pki.root_cert,
        pki.root_key,
    )
    pdf = _sign_new(pki, tmp_path / "forged_delegated", with_timestamp=True)
    _embed_validation_info(
        pdf,
        ValidationInfo(
            ocsp_responses=[forged_leaf, valid_intermediate],
            crls=[],
            certificates=pki.chain_ders,
        ),
    )
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is False
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)


def test_detect_pades_level_legacy_validation_exception_returns_unknown(
    pki: PKI, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from pdfsigner.core.validator.signature_validation import detect_pades_level

    pdf = _sign_new(pki, tmp_path / "legacy_malformed", with_timestamp=True)

    def _raise_validation_error(*args, **kwargs):
        raise RuntimeError("malformed signature structure")

    monkeypatch.setattr(
        "pyhanko.sign.validation.validate_pdf_signature",
        _raise_validation_error,
    )
    with open(pdf, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        with pytest.warns(DeprecationWarning):
            info = detect_pades_level(pdf, reader, True)
    assert info.pades_level == PAdESLevel.UNKNOWN
    assert info.pades_level != PAdESLevel.B_T


def test_detect_pades_level_legacy_malformed_cms_returns_unknown(pki: PKI, tmp_path: Path):
    from pdfsigner.core.validator.signature_validation import detect_pades_level

    pdf = _sign_new(pki, tmp_path / "legacy_malformed_cms_source", with_timestamp=True)
    corrupted = tmp_path / "legacy_malformed_cms.pdf"
    _corrupt_signature_contents(pdf, corrupted)
    with open(corrupted, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        with pytest.warns(DeprecationWarning):
            info = detect_pades_level(corrupted, reader, True)
    assert info.pades_level == PAdESLevel.UNKNOWN
    assert info.pades_level != PAdESLevel.B_T
    assert any(
        "parse" in reason.lower() or "signature" in reason.lower() for reason in info.reasons
    )


def test_b_lt_rejects_partial_chain_missing_root(pki: PKI, tmp_path: Path):
    pdf = _sign_new(
        pki,
        tmp_path / "partial_chain",
        with_timestamp=True,
        signer=pki.leaf_only_signer,
    )
    _embed_validation_info(
        pdf,
        ValidationInfo(
            ocsp_responses=[],
            crls=pki.crl_revinfo(),
            certificates=[_der(pki.leaf_cert), _der(pki.intermediate_cert)],
        ),
    )
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is False
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)
    assert any("chain" in reason.lower() for reason in ltv.reasons)


def test_b_lt_requires_intermediate_revocation(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "missing_inter_rev", with_timestamp=True)
    _embed_validation_info(
        pdf,
        ValidationInfo(
            ocsp_responses=[],
            crls=[_make_crl(pki.intermediate_cert, pki.intermediate_key)],
            certificates=pki.chain_ders,
        ),
    )
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.has_vri_for_signature is True
    assert ltv.has_complete_revinfo is False
    assert ltv.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)
    assert any(
        "intermediate" in reason.lower() or "revocation" in reason.lower() for reason in ltv.reasons
    )


def test_assess_pades_level_requires_non_none_status(pki: PKI, tmp_path: Path):
    from pdfsigner.core.validator.pades_assessment import assess_pades_level

    pdf = _sign_new(pki, tmp_path / "status_required", with_timestamp=True)
    with open(pdf, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        sig = reader.embedded_regular_signatures[0]
        with pytest.raises(TypeError):
            assess_pades_level(pdf, reader, sig)
        info = assess_pades_level(
            pdf,
            reader,
            sig,
            status=None,
            doc_timestamps=[],
        )
    assert info.pades_level == PAdESLevel.UNKNOWN
    assert info.pades_level not in (PAdESLevel.B_LT, PAdESLevel.B_LTA)


def test_no_dss_valid_doc_timestamp_reason_is_not_misleading(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "no_dss_ts", with_timestamp=True)
    _add_doc_timestamp(pki, pdf)
    result = pki.validator().validate(pdf)
    ltv = result.signatures[0].ltv_info
    assert ltv is not None
    assert ltv.pades_level == PAdESLevel.B_T
    assert ltv.archive_timestamp_valid is True
    assert ltv.archive_timestamp_covers_dss is False
    reasons = [reason.lower() for reason in ltv.reasons]
    assert any("no dss" in reason for reason in reasons)
    assert not any(
        "valid document timestamp covers the dss revision" in reason for reason in reasons
    )


def test_detect_pades_level_legacy_uses_real_validation(pki: PKI, tmp_path: Path):
    from pdfsigner.core.validator.signature_validation import detect_pades_level

    pdf = _sign_new(pki, tmp_path / "legacy_real", with_timestamp=True)
    with open(pdf, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        with pytest.warns(DeprecationWarning):
            info = detect_pades_level(pdf, reader, True)
    assert info.pades_level == PAdESLevel.B_T

    tampered = tmp_path / "legacy_tampered.pdf"
    _tamper_signature(pdf, tampered)
    with open(tampered, "rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        with pytest.warns(DeprecationWarning):
            tampered_info = detect_pades_level(tampered, reader, True)
    assert tampered_info.pades_level == PAdESLevel.UNKNOWN


def test_reports_show_pades_level_and_reasons(pki: PKI, tmp_path: Path):
    pdf = _sign_new(pki, tmp_path / "report", with_timestamp=True)
    _embed_dss_vri(pki, pdf, include_revinfo=False)
    result = pki.validator().validate(pdf)
    generator = ValidationReportGenerator()
    json_data = json.loads(generator.generate_json([result]))
    report_sig = json_data["files"][0]["signatures"][0]
    assert report_sig["pades_level"] == PAdESLevel.B_T.value
    assert report_sig["pades_reasons"]
    assert report_sig["ltv_info"]["reasons"] == report_sig["pades_reasons"]
    assert any("revocation" in reason.lower() for reason in report_sig["pades_reasons"])
    csv_text = generator.generate_csv([result])
    assert PAdESLevel.B_T.value in csv_text
    assert "revocation" in csv_text.lower()
    pdf_report = generator.generate_pdf([result])
    assert pdf_report.startswith(b"%PDF")
    eidas_report = generate_eidas_report(result, pdf)
    eidas_sig = eidas_report["signatures"][0]
    assert eidas_sig["pades_level"] == PAdESLevel.B_T.value
    assert eidas_sig["pades_reasons"] == report_sig["pades_reasons"]
    assert eidas_sig["signature_attributes"]["pades_reasons"] == report_sig["pades_reasons"]
