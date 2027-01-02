"""Tests for post-sign verification foundation (offline signed-output checks)."""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from datetime import UTC, datetime, timedelta
from pathlib import Path

import fitz
import pytest
from cryptography.hazmat.primitives import serialization
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec, SigSeedSubFilter

from pdfsigner.core.validator import post_sign
from pdfsigner.core.validator.pdf_validator import (
    LTVInfo,
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.core.validator.post_sign import (
    SignedOutputVerification,
    verify_signed_output,
)
from pdfsigner.core.validator.validation_context import ValidationPolicy
from tests.fixtures.test_certificates import create_rsa_key, create_x509_certificate

TEST_PDF_PASSWORD = "user-secret"  # noqa: S105
TEST_OWNER_PASSWORD = "owner-secret"  # noqa: S105
WRONG_PDF_PASSWORD = "wrong-password"  # noqa: S105
SIGNER_NOT_TRUSTED = "Signature is intact but signer certificate is not trusted"


def _make_pdf(path: Path, text: str = "Post-sign verification test") -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=500)
        page.insert_text((40, 60), text)
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _make_encrypted_pdf(path: Path) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=500)
        page.insert_text((40, 60), "Encrypted post-sign test")
        doc.save(
            str(path),
            encryption=fitz.PDF_ENCRYPT_AES_256,
            owner_pw=TEST_OWNER_PASSWORD,
            user_pw=TEST_PDF_PASSWORD,
        )
    finally:
        doc.close()
    return path


def _sign_pdf(
    source: Path,
    output: Path,
    signer: signers.SimpleSigner,
    *,
    field_name: str = "Signature1",
) -> Path:
    with open(source, "rb") as inf:
        writer = IncrementalPdfFileWriter(inf)
        result = signers.sign_pdf(
            writer,
            signers.PdfSignatureMetadata(
                field_name=field_name,
                subfilter=SigSeedSubFilter.PADES,
            ),
            signer=signer,
            new_field_spec=SigFieldSpec(sig_field_name=field_name),
        )
        output.write_bytes(result.getbuffer())
    return output


@pytest.fixture(scope="module")
def simple_signer(tmp_path_factory: pytest.TempPathFactory) -> signers.SimpleSigner:
    cert_dir = tmp_path_factory.mktemp("post_sign_certs")
    now = datetime.now(UTC)
    key = create_rsa_key()
    cert = create_x509_certificate(
        key,
        common_name="Post Sign Test Signer",
        not_before=now - timedelta(days=1),
        not_after=now + timedelta(days=30),
    )
    key_file = cert_dir / "signer-key.pem"
    cert_file = cert_dir / "signer-cert.pem"
    key_file.write_bytes(
        key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_file.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return signers.SimpleSigner.load(
        key_file=str(key_file),
        cert_file=str(cert_file),
        ca_chain_files=None,
        key_passphrase=None,
    )


@pytest.fixture(scope="module")
def signed_bb_pdf(
    tmp_path_factory: pytest.TempPathFactory,
    simple_signer: signers.SimpleSigner,
) -> Path:
    base = tmp_path_factory.mktemp("post_sign_bb")
    source = _make_pdf(base / "source.pdf")
    return _sign_pdf(source, base / "signed.pdf", simple_signer)


@pytest.fixture(scope="module")
def multi_signed_pdf(
    tmp_path_factory: pytest.TempPathFactory,
    signed_bb_pdf: Path,
    simple_signer: signers.SimpleSigner,
) -> Path:
    base = tmp_path_factory.mktemp("post_sign_multi")
    return _sign_pdf(
        signed_bb_pdf,
        base / "multi.pdf",
        simple_signer,
        field_name="Sig2",
    )


def _make_info(
    *,
    field_name: str = "Signature1",
    status: SignatureStatus = SignatureStatus.INTACT_UNTRUSTED,
    trusted: bool = False,
    integrity_ok: bool = True,
    pades_level: PAdESLevel = PAdESLevel.B_B,
    ltv_reasons: tuple[str, ...] = ("PAdES B-B: basic signature",),
    status_message: str = SIGNER_NOT_TRUSTED,
    trust_problem: str | None = "SIGNER_NOT_TRUSTED",
) -> SignatureInfo:
    return SignatureInfo(
        signer_name="Test Signer",
        signer_email=None,
        signing_time=None,
        is_timestamp_valid=False,
        certificate_issuer="PDFSigner Test",
        certificate_serial="1",
        certificate_valid_from=None,
        certificate_valid_to=None,
        status=status,
        status_message=status_message,
        field_name=field_name,
        covers_whole_document=True,
        is_modification_allowed=False,
        page_number=1,
        ltv_info=LTVInfo(pades_level=pades_level, reasons=list(ltv_reasons)),
        trusted=trusted,
        integrity_ok=integrity_ok,
        trust_problem=trust_problem,
    )


def _make_result(
    *signatures: SignatureInfo,
    error: str | None = None,
    error_code: str | None = None,
) -> ValidationResult:
    result = ValidationResult(
        file_path=Path("output.pdf"),
        is_signed=bool(signatures),
        signature_count=len(signatures),
        all_valid=bool(signatures)
        and all(signature.status == SignatureStatus.VALID for signature in signatures),
        all_trusted=bool(signatures) and all(signature.trusted for signature in signatures),
        signatures=list(signatures),
        error=error,
    )
    if error_code is not None:
        result.error_code = error_code  # type: ignore[attr-defined]
    return result


def _capture_validator(
    monkeypatch: pytest.MonkeyPatch,
    result: ValidationResult,
) -> dict[str, object]:
    captured: dict[str, object] = {}

    class _FakeValidator:
        def __init__(self, trust_store=None, policy=None):
            captured["trust_store"] = trust_store
            captured["policy"] = policy

        def validate(self, pdf_path: Path) -> ValidationResult:
            captured["pdf_path"] = Path(pdf_path)
            return result

    monkeypatch.setattr(post_sign, "PDFValidator", _FakeValidator)
    return captured


def _force_result(monkeypatch: pytest.MonkeyPatch, result: ValidationResult) -> None:
    class _FakeValidator:
        def __init__(self, trust_store=None, policy=None):
            self.trust_store = trust_store
            self.policy = policy

        def validate(self, pdf_path: Path) -> ValidationResult:
            return result

    monkeypatch.setattr(post_sign, "PDFValidator", _FakeValidator)


def test_verify_real_self_signed_bb_separates_integrity_and_trust(signed_bb_pdf: Path) -> None:
    result = verify_signed_output(signed_bb_pdf)

    assert isinstance(result, SignedOutputVerification)
    assert result.checked is True
    assert result.signature_field == "Signature1"
    assert result.valid is True
    assert result.trusted is False
    assert result.status in (SignatureStatus.INTACT_UNTRUSTED, SignatureStatus.VALID)
    assert result.pades_level == PAdESLevel.B_B
    assert result.error is None
    assert result.reasons
    assert any("trust" in reason.lower() for reason in result.reasons)
    assert any("pades b-b" in reason.lower() for reason in result.reasons)


def test_verify_named_signature_field_succeeds(signed_bb_pdf: Path) -> None:
    result = verify_signed_output(signed_bb_pdf, signature_field="Signature1")

    assert result.checked is True
    assert result.signature_field == "Signature1"
    assert result.valid is True
    assert result.trusted is False
    assert result.error is None


def test_verify_missing_signature_field_fails_checked(signed_bb_pdf: Path) -> None:
    result = verify_signed_output(signed_bb_pdf, signature_field="DoesNotExist")

    assert result.checked is True
    assert result.valid is False
    assert result.trusted is False
    assert result.signature_field == "DoesNotExist"
    assert result.status == SignatureStatus.UNKNOWN
    assert result.pades_level == PAdESLevel.UNKNOWN
    assert result.error == "signature_field_not_found"
    assert any("doesnotexist" in reason.lower() for reason in result.reasons)
    assert any("Signature1" in reason for reason in result.reasons)


def test_verify_tampered_pdf_is_invalid(signed_bb_pdf: Path, tmp_path: Path) -> None:
    tampered = tmp_path / "tampered.pdf"
    with fitz.open(signed_bb_pdf) as doc:
        doc[0].insert_text((40, 140), "TAMPERED")
        doc.save(str(tampered))

    result = verify_signed_output(tampered)

    assert result.checked is True
    assert result.valid is False
    assert result.trusted is False
    assert result.signature_field == "Signature1"
    assert result.status == SignatureStatus.INVALID
    assert result.error is None
    assert result.reasons
    assert any(
        "invalid" in reason.lower() or "modified" in reason.lower() for reason in result.reasons
    )


def test_multiple_signatures_require_named_field(multi_signed_pdf: Path) -> None:
    result = verify_signed_output(multi_signed_pdf)

    assert result.checked is True
    assert result.valid is False
    assert result.trusted is False
    assert result.signature_field is None
    assert result.status == SignatureStatus.UNKNOWN
    assert result.pades_level == PAdESLevel.UNKNOWN
    assert result.error == "multiple_signatures"
    assert any("Signature1" in reason and "Sig2" in reason for reason in result.reasons)


def test_multiple_signatures_select_named_field(multi_signed_pdf: Path) -> None:
    result = verify_signed_output(multi_signed_pdf, signature_field="Sig2")

    assert result.checked is True
    assert result.signature_field == "Sig2"
    assert result.valid is True
    assert result.trusted is False
    assert result.status in (SignatureStatus.INTACT_UNTRUSTED, SignatureStatus.VALID)
    assert result.pades_level == PAdESLevel.B_B
    assert result.error is None


def test_unsigned_pdf_fails_with_no_signatures(tmp_path: Path) -> None:
    unsigned = _make_pdf(tmp_path / "unsigned.pdf")

    result = verify_signed_output(unsigned)

    assert result.checked is True
    assert result.valid is False
    assert result.trusted is False
    assert result.signature_field is None
    assert result.status == SignatureStatus.UNKNOWN
    assert result.pades_level == PAdESLevel.UNKNOWN
    assert result.error == "no_signatures"
    assert result.reasons


def test_encrypted_pdf_without_password_skips_verification(tmp_path: Path) -> None:
    encrypted = _make_encrypted_pdf(tmp_path / "encrypted.pdf")

    result = verify_signed_output(encrypted)

    assert result.checked is False
    assert result.valid is False
    assert result.trusted is False
    assert result.error == "encrypted_requires_password"
    assert result.status == SignatureStatus.UNKNOWN
    assert result.pades_level == PAdESLevel.UNKNOWN
    assert any(
        "encrypt" in reason.lower() or "password" in reason.lower() for reason in result.reasons
    )


def test_encrypted_pdf_with_password_does_not_raise_without_validator_support(
    tmp_path: Path,
) -> None:
    encrypted = _make_encrypted_pdf(tmp_path / "encrypted.pdf")

    result = verify_signed_output(encrypted, password=TEST_PDF_PASSWORD)

    assert result.checked is False
    assert result.valid is False
    assert result.error == "encrypted_requires_password"


def test_password_is_forwarded_when_validator_supports_it(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    calls: list[str | None] = []

    class _PasswordValidator:
        def __init__(self, trust_store=None, policy=None):
            self.trust_store = trust_store
            self.policy = policy

        def validate(
            self,
            pdf_path: Path,
            password: str | None = None,
        ) -> ValidationResult:
            calls.append(password)
            if password != TEST_PDF_PASSWORD:
                return _make_result(
                    error="PDF is encrypted and requires a password",
                    error_code="password_required",
                )
            return _make_result(_make_info())

    monkeypatch.setattr(post_sign, "PDFValidator", _PasswordValidator)

    success = verify_signed_output(tmp_path / "encrypted.pdf", password=TEST_PDF_PASSWORD)
    assert calls == [TEST_PDF_PASSWORD]
    assert success.checked is True
    assert success.valid is True
    assert success.error is None

    missing = verify_signed_output(tmp_path / "encrypted.pdf")
    assert calls[-1] is None
    assert missing.checked is False
    assert missing.error == "password_required"

    wrong = verify_signed_output(tmp_path / "encrypted.pdf", password=WRONG_PDF_PASSWORD)
    assert calls[-1] == WRONG_PDF_PASSWORD
    assert wrong.checked is False
    assert wrong.error == "password_required"


def test_future_encrypted_error_code_is_preserved(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    result = _make_result(
        error="Incorrect PDF password",
        error_code="password_incorrect",
    )
    _force_result(monkeypatch, result)

    verification = verify_signed_output(
        tmp_path / "encrypted.pdf",
        password=WRONG_PDF_PASSWORD,
    )

    assert verification.checked is False
    assert verification.valid is False
    assert verification.error == "password_incorrect"
    assert verification.reasons == ("Incorrect PDF password",)


def test_validator_error_marks_checked_false(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _force_result(monkeypatch, _make_result(error="Could not read PDF"))

    result = verify_signed_output(tmp_path / "broken.pdf")

    assert result.checked is False
    assert result.valid is False
    assert result.trusted is False
    assert result.error == "Could not read PDF"
    assert result.reasons == ("Could not read PDF",)


def test_validator_exception_returns_checked_false_without_raising(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    class _BoomValidator:
        def __init__(self, trust_store=None, policy=None):
            self.trust_store = trust_store
            self.policy = policy

        def validate(self, pdf_path: Path) -> ValidationResult:
            raise RuntimeError("validator exploded")

    monkeypatch.setattr(post_sign, "PDFValidator", _BoomValidator)

    result = verify_signed_output(tmp_path / "any.pdf", signature_field="Signature1")

    assert result.checked is False
    assert result.valid is False
    assert result.trusted is False
    assert result.signature_field == "Signature1"
    assert result.status == SignatureStatus.UNKNOWN
    assert result.pades_level == PAdESLevel.UNKNOWN
    assert result.error == "validator exploded"
    assert "validator exploded" in result.reasons


def test_validator_construction_exception_returns_checked_false(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    def _boom(*args, **kwargs):
        raise RuntimeError("validator init failed")

    monkeypatch.setattr(post_sign, "PDFValidator", _boom)

    result = verify_signed_output(tmp_path / "any.pdf")

    assert result.checked is False
    assert result.valid is False
    assert result.error == "validator init failed"
    assert "validator init failed" in result.reasons


def test_missing_file_returns_checked_false_without_raising(tmp_path: Path) -> None:
    result = verify_signed_output(tmp_path / "missing.pdf")

    assert result.checked is False
    assert result.valid is False
    assert result.error is not None
    assert result.error.strip() != ""
    assert result.reasons


def test_default_policy_is_offline(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    captured = _capture_validator(monkeypatch, _make_result(_make_info()))

    result = verify_signed_output(tmp_path / "signed.pdf")

    assert result.checked is True
    assert result.valid is True
    policy = captured["policy"]
    assert isinstance(policy, ValidationPolicy)
    assert policy.allow_network is False
    assert captured["pdf_path"] == tmp_path / "signed.pdf"


def test_explicit_network_policy_is_forced_offline(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    captured = _capture_validator(monkeypatch, _make_result(_make_info()))
    supplied = ValidationPolicy(
        use_system_roots=False,
        allow_network=True,
        revocation_mode="hard-fail",
        network_timeout=3,
    )

    result = verify_signed_output(tmp_path / "signed.pdf", policy=supplied)

    assert result.checked is True
    policy = captured["policy"]
    assert isinstance(policy, ValidationPolicy)
    assert policy.allow_network is False
    assert policy.use_system_roots is False
    assert policy.revocation_mode == "hard-fail"
    assert policy.network_timeout == 3


def test_integrity_and_trust_are_reported_separately(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _force_result(
        monkeypatch,
        _make_result(
            _make_info(
                status=SignatureStatus.INTACT_UNTRUSTED,
                trusted=False,
                integrity_ok=True,
            )
        ),
    )
    untrusted = verify_signed_output(tmp_path / "untrusted.pdf")
    assert untrusted.valid is True
    assert untrusted.trusted is False
    assert untrusted.status == SignatureStatus.INTACT_UNTRUSTED

    _force_result(
        monkeypatch,
        _make_result(
            _make_info(
                status=SignatureStatus.VALID,
                trusted=True,
                integrity_ok=True,
                pades_level=PAdESLevel.B_LT,
                ltv_reasons=("PAdES B-LT: VRI entry and complete revocation information present",),
                status_message="Valid and trusted signature",
                trust_problem=None,
            )
        ),
    )
    trusted = verify_signed_output(tmp_path / "trusted.pdf")
    assert trusted.valid is True
    assert trusted.trusted is True
    assert trusted.pades_level == PAdESLevel.B_LT
    assert any("trusted" in reason.lower() for reason in trusted.reasons)
    assert any("pades b-lt" in reason.lower() for reason in trusted.reasons)

    _force_result(
        monkeypatch,
        _make_result(
            _make_info(
                status=SignatureStatus.INVALID,
                trusted=False,
                integrity_ok=False,
                pades_level=PAdESLevel.UNKNOWN,
                ltv_reasons=("PAdES level unknown: signature invalid",),
                status_message="Signature is invalid or document was modified",
                trust_problem=None,
            )
        ),
    )
    invalid = verify_signed_output(tmp_path / "invalid.pdf")
    assert invalid.valid is False
    assert invalid.trusted is False
    assert invalid.status == SignatureStatus.INVALID
    assert any("invalid" in reason.lower() for reason in invalid.reasons)


def test_reasons_include_ltv_and_trust_missing_in_status_message(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    _force_result(
        monkeypatch,
        _make_result(
            _make_info(
                status_message="Signature processed",
                trust_problem="SIGNER_NOT_TRUSTED",
                ltv_reasons=("PAdES B-B: basic signature", "No VRI entry"),
            )
        ),
    )

    result = verify_signed_output(tmp_path / "signed.pdf")

    assert result.reasons[0] == "Signature processed"
    assert "Signer certificate is not trusted" in result.reasons
    assert "Trust problem: SIGNER_NOT_TRUSTED" in result.reasons
    assert "PAdES B-B: basic signature" in result.reasons
    assert "No VRI entry" in result.reasons


def test_missing_ltv_info_defaults_to_unknown_level(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    info = _make_info()
    info.ltv_info = None
    _force_result(monkeypatch, _make_result(info))

    result = verify_signed_output(tmp_path / "signed.pdf")

    assert result.pades_level == PAdESLevel.UNKNOWN
    assert any("pades level: unknown" in reason.lower() for reason in result.reasons)


def test_signed_output_verification_is_frozen(signed_bb_pdf: Path) -> None:
    result = verify_signed_output(signed_bb_pdf)

    with pytest.raises(FrozenInstanceError):
        result.valid = False


def test_pdf_validator_field_names_filters_signatures(multi_signed_pdf: Path) -> None:
    from pdfsigner.core.validator.pdf_validator import PDFValidator

    result = PDFValidator().validate(multi_signed_pdf, field_names={"Sig2"})

    assert result.is_signed is True
    assert result.signature_count == 1
    assert [signature.field_name for signature in result.signatures] == ["Sig2"]


def test_pdf_validator_unknown_requested_field_returns_error(signed_bb_pdf: Path) -> None:
    from pdfsigner.core.validator.pdf_validator import PDFValidator

    result = PDFValidator().validate(signed_bb_pdf, field_names={"DoesNotExist"})

    assert result.is_signed is False
    assert result.signature_count == 0
    assert result.all_valid is False
    assert result.error is not None
    assert "DoesNotExist" in result.error
