"""Real integration tests for signing password-protected PDFs incrementally."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.crypt import AuthStatus
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import IndirectObject, pdf_name
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.pdf_security import (
    PDFPasswordRequiredError,
    PDFPermissionError,
)
from pdfsigner.core.signer.batch_manager import BatchManager
from pdfsigner.core.signer.multi_signer import MultiSignatureHandler
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance
from tests.fixtures.test_certificates import create_basic_pkcs12

OWNER_PASSWORD = "owner-secret"  # noqa: S105
USER_PASSWORD = "user-secret"  # noqa: S105
WRONG_PASSWORD = "wrong-password"  # noqa: S105
EMPTY_PASSWORD = ""  # noqa: S105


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
    directory = tmp_path_factory.mktemp("encrypted_signer")
    path, password = create_basic_pkcs12(directory / "signer.p12")
    return create_pkcs12_signer(path, password)


def _create_page(rotation: int | None = None) -> generic.DictionaryObject:
    page = generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): generic.ArrayObject(
                [generic.NumberObject(value) for value in (0, 0, 612, 792)]
            ),
            pdf_name("/Resources"): generic.DictionaryObject(),
        }
    )
    if rotation:
        page[pdf_name("/Rotate")] = generic.NumberObject(rotation)
    return page


def _create_encrypted_pdf(
    path: Path,
    *,
    owner_password: str = OWNER_PASSWORD,
    user_password: str = USER_PASSWORD,
    permissions: StandardPermissions = StandardPermissions.allow_everything(),
    rotations: list[int | None] | None = None,
) -> Path:
    writer = PdfFileWriter()
    for rotation in rotations or [None]:
        writer.insert_page(_create_page(rotation))
    writer.encrypt(owner_password, user_password, perms=permissions)
    with path.open("wb") as output:
        writer.write(output)
    return path


def _create_plain_pdf(path: Path, text: str = "Plain document") -> Path:
    doc = fitz.open()
    page = doc.new_page(width=612, height=792)
    page.insert_text((72, 72), text)
    doc.save(str(path))
    doc.close()
    return path


def _create_fitz_encrypted_pdf(
    path: Path,
    *,
    owner_password: str = OWNER_PASSWORD,
    user_password: str = USER_PASSWORD,
    text: str = "Encrypted document content",
    pages: int = 1,
    rotations: list[int | None] | None = None,
) -> Path:
    doc = fitz.open()
    for index in range(pages):
        page = doc.new_page(width=612, height=792)
        page.insert_text((72, 72), f"{text} {index + 1}")
        rotation = rotations[index] if rotations else 0
        if rotation:
            page.set_rotation(rotation)
    doc.save(
        str(path),
        encryption=fitz.PDF_ENCRYPT_AES_256,
        owner_pw=owner_password,
        user_pw=user_password,
        permissions=int(
            fitz.PDF_PERM_PRINT
            | fitz.PDF_PERM_MODIFY
            | fitz.PDF_PERM_COPY
            | fitz.PDF_PERM_ANNOTATE
            | fitz.PDF_PERM_FORM
        ),
    )
    doc.close()
    return path


def _auth_flags(path: Path, password: str):
    with path.open("rb") as handle:
        reader = PdfFileReader(handle, strict=False)
        auth = reader.decrypt(password)
        return auth.status, auth.permission_flags


def _assert_encrypted_signed(
    path: Path,
    signer,
    password: str,
    *,
    expected_count: int = 1,
) -> None:
    assert path.exists()
    context = ValidationContext(trust_roots=[signer.signing_cert])
    with path.open("rb") as handle:
        reader = PdfFileReader(handle, strict=False)
        assert reader.encrypted is True
        user_auth = reader.decrypt(password)
        assert user_auth.status in (AuthStatus.USER, AuthStatus.OWNER)
        signatures = list(reader.embedded_regular_signatures)
        assert len(signatures) == expected_count
        for signature in signatures:
            status = validate_pdf_signature(
                signature,
                signer_validation_context=context,
            )
            assert status.intact is True
            assert status.valid is True


def _assert_no_temp_outputs(directory: Path) -> None:
    assert not list(directory.glob(".*.tmp.*"))


def test_sign_with_user_password_outputs_encrypted_valid_signature(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    input_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf")
    original = input_path.read_bytes()
    input_flags = _auth_flags(input_path, USER_PASSWORD)
    output_path = tmp_path / "signed.pdf"

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        password=USER_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert result.output_path == output_path
    assert any("no tsa url" in warning.lower() for warning in result.warnings)
    assert not any(
        "ltv" in warning.lower() or "archive timestamp" in warning.lower()
        for warning in result.warnings
    )
    assert input_path.read_bytes() == original
    assert output_path.read_bytes().startswith(original)
    _assert_encrypted_signed(output_path, p12_signer, USER_PASSWORD)
    assert _auth_flags(output_path, USER_PASSWORD) == input_flags
    owner_status, _owner_flags = _auth_flags(output_path, OWNER_PASSWORD)
    assert owner_status is AuthStatus.OWNER
    with fitz.open(output_path) as doc:
        assert doc.needs_pass
        assert doc.authenticate(USER_PASSWORD)
        assert doc.page_count == 1
    _assert_no_temp_outputs(tmp_path)


def test_sign_with_wrong_password_creates_no_output_and_preserves_input(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    input_path = _create_encrypted_pdf(tmp_path / "locked.pdf")
    original = input_path.read_bytes()
    output_path = tmp_path / "wrong.pdf"
    signer = PDFSigner(signer=p12_signer)

    result = signer.sign_pdf(
        input_path,
        output_path=output_path,
        password=WRONG_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is False
    assert result.output_path is None
    assert "password" in (result.error or "").lower()
    assert not output_path.exists()
    assert input_path.read_bytes() == original
    _assert_no_temp_outputs(tmp_path)

    auto_result = signer.sign_pdf(input_path, password=WRONG_PASSWORD, embed_ltv=False)
    assert auto_result.success is False
    assert auto_result.output_path is None
    assert not (tmp_path / "locked_signed.pdf").exists()
    assert input_path.read_bytes() == original

    with pytest.raises(PDFPasswordRequiredError):
        signer._validate_pdf(input_path)
    with pytest.raises(PDFPasswordRequiredError):
        signer._validate_pdf(input_path, WRONG_PASSWORD)


def test_empty_user_password_signs_without_password_prompt(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    input_path = _create_encrypted_pdf(
        tmp_path / "empty_user.pdf",
        owner_password=OWNER_PASSWORD,
        user_password=EMPTY_PASSWORD,
    )
    original = input_path.read_bytes()
    output_path = tmp_path / "signed.pdf"

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert input_path.read_bytes() == original
    _assert_encrypted_signed(output_path, p12_signer, EMPTY_PASSWORD)
    empty_status, _flags = _auth_flags(output_path, EMPTY_PASSWORD)
    assert empty_status is AuthStatus.USER
    owner_status, _flags = _auth_flags(output_path, OWNER_PASSWORD)
    assert owner_status is AuthStatus.OWNER


def test_owner_password_signs_with_restricted_permissions(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    restricted = StandardPermissions.ALLOW_PRINTING
    input_path = _create_encrypted_pdf(
        tmp_path / "restricted.pdf",
        permissions=restricted,
    )
    original = input_path.read_bytes()
    output_path = tmp_path / "signed.pdf"

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        password=OWNER_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert input_path.read_bytes() == original
    _assert_encrypted_signed(output_path, p12_signer, USER_PASSWORD)
    user_status, user_flags = _auth_flags(output_path, USER_PASSWORD)
    assert user_status is AuthStatus.USER
    assert user_flags == restricted
    owner_status, _owner_flags = _auth_flags(output_path, OWNER_PASSWORD)
    assert owner_status is AuthStatus.OWNER


def test_restricted_user_rejected_preserves_input_and_no_output(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    input_path = _create_encrypted_pdf(
        tmp_path / "restricted.pdf",
        permissions=StandardPermissions.ALLOW_PRINTING,
    )
    original = input_path.read_bytes()
    output_path = tmp_path / "signed.pdf"
    signer = PDFSigner(signer=p12_signer)

    result = signer.sign_pdf(
        input_path,
        output_path=output_path,
        password=USER_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is False
    assert result.output_path is None
    error = (result.error or "").lower()
    assert "permission" in error
    assert "owner password" in error
    assert not output_path.exists()
    assert not (tmp_path / "restricted_signed.pdf").exists()
    assert input_path.read_bytes() == original
    _assert_no_temp_outputs(tmp_path)

    with pytest.raises(PDFPermissionError):
        signer._validate_pdf(input_path, USER_PASSWORD)


def test_empty_user_password_with_restricted_permissions_requires_owner(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    restricted = StandardPermissions.ALLOW_PRINTING
    input_path = _create_encrypted_pdf(
        tmp_path / "empty_restricted.pdf",
        owner_password=OWNER_PASSWORD,
        user_password=EMPTY_PASSWORD,
        permissions=restricted,
    )
    original = input_path.read_bytes()
    signer = PDFSigner(signer=p12_signer)

    failed_output = tmp_path / "failed.pdf"
    failed = signer.sign_pdf(
        input_path,
        output_path=failed_output,
        embed_ltv=False,
    )
    assert failed.success is False
    assert "permission" in (failed.error or "").lower()
    assert not failed_output.exists()
    assert input_path.read_bytes() == original

    output_path = tmp_path / "signed.pdf"
    result = signer.sign_pdf(
        input_path,
        output_path=output_path,
        password=OWNER_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert input_path.read_bytes() == original
    _assert_encrypted_signed(output_path, p12_signer, EMPTY_PASSWORD)
    user_status, user_flags = _auth_flags(output_path, EMPTY_PASSWORD)
    assert user_status is AuthStatus.USER
    assert user_flags == restricted
    owner_status, _flags = _auth_flags(output_path, OWNER_PASSWORD)
    assert owner_status is AuthStatus.OWNER


def test_sign_pymupdf_direct_encrypt_preserves_encryption_and_content(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    input_path = _create_fitz_encrypted_pdf(
        tmp_path / "fitz_encrypted.pdf",
        text="Sensitive encrypted content",
    )
    original = input_path.read_bytes()
    with input_path.open("rb") as handle:
        raw_reader = PdfFileReader(handle, strict=False)
        raw_encrypt = raw_reader.trailer.raw_get("/Encrypt")
    assert isinstance(raw_encrypt, generic.DictionaryObject)
    assert not isinstance(raw_encrypt, IndirectObject)
    input_flags = _auth_flags(input_path, USER_PASSWORD)
    output_path = tmp_path / "signed.pdf"

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        password=USER_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert input_path.read_bytes() == original
    assert output_path.read_bytes().startswith(original)
    _assert_encrypted_signed(output_path, p12_signer, USER_PASSWORD)
    assert _auth_flags(output_path, USER_PASSWORD) == input_flags
    owner_status, _flags = _auth_flags(output_path, OWNER_PASSWORD)
    assert owner_status is AuthStatus.OWNER
    with fitz.open(output_path) as doc:
        assert doc.needs_pass
        assert doc.authenticate(USER_PASSWORD)
        assert "Sensitive encrypted content" in doc[0].get_text()


def test_sign_multipage_pymupdf_direct_encrypt_preserves_encryption_and_stamps(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    input_path = _create_fitz_encrypted_pdf(
        tmp_path / "fitz_encrypted_multipage.pdf",
        text="Sensitive encrypted content",
        pages=3,
        rotations=[0, 90, 180],
    )
    original = input_path.read_bytes()
    with input_path.open("rb") as handle:
        raw_reader = PdfFileReader(handle, strict=False)
        raw_encrypt = raw_reader.trailer.raw_get("/Encrypt")
    assert isinstance(raw_encrypt, generic.DictionaryObject)
    assert not isinstance(raw_encrypt, IndirectObject)
    input_flags = _auth_flags(input_path, USER_PASSWORD)
    output_path = tmp_path / "signed.pdf"

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=SignatureAppearance(visible=True, page="all"),
        password=USER_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert any("visual-only" in warning.lower() for warning in result.warnings)
    assert input_path.read_bytes() == original
    assert output_path.read_bytes().startswith(original)
    _assert_encrypted_signed(output_path, p12_signer, USER_PASSWORD)
    assert _auth_flags(output_path, USER_PASSWORD) == input_flags
    owner_status, _flags = _auth_flags(output_path, OWNER_PASSWORD)
    assert owner_status is AuthStatus.OWNER
    with fitz.open(output_path) as doc:
        assert doc.needs_pass
        assert doc.authenticate(USER_PASSWORD)
        assert doc.page_count == 3
        assert doc[1].get_image_info()
        assert doc[2].get_image_info()
    _assert_no_temp_outputs(tmp_path)


def test_sign_already_signed_encrypted_preserves_prior_signature(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    input_path = _create_encrypted_pdf(tmp_path / "original.pdf")
    original = input_path.read_bytes()
    first_output = tmp_path / "first.pdf"
    second_output = tmp_path / "second.pdf"
    signer = PDFSigner(signer=p12_signer)

    first = signer.sign_pdf(
        input_path,
        output_path=first_output,
        password=USER_PASSWORD,
        embed_ltv=False,
    )
    assert first.success is True, first.error
    first_bytes = first_output.read_bytes()

    second = signer.sign_pdf(
        first_output,
        output_path=second_output,
        password=USER_PASSWORD,
        embed_ltv=False,
    )

    assert second.success is True, second.error
    assert input_path.read_bytes() == original
    assert first_output.read_bytes() == first_bytes
    assert second_output.read_bytes().startswith(first_bytes)
    _assert_encrypted_signed(second_output, p12_signer, USER_PASSWORD, expected_count=2)
    with second_output.open("rb") as handle:
        reader = PdfFileReader(handle, strict=False)
        reader.decrypt(USER_PASSWORD)
        field_names = [sig.field_name for sig in reader.embedded_regular_signatures]
    assert field_names == ["Signature1", "Signature2"]


def test_multi_signature_handler_reads_encrypted_signed_pdf(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    input_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf")
    signed_path = tmp_path / "signed.pdf"
    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=signed_path,
        password=USER_PASSWORD,
        embed_ltv=False,
    )
    assert result.success is True, result.error

    handler = MultiSignatureHandler()
    existing = handler.get_existing_signatures(signed_path, password=USER_PASSWORD)

    assert len(existing) == 1
    assert existing[0].field_name == "Signature1"
    assert existing[0].signer_name
    assert isinstance(existing[0].is_valid, bool)
    assert (
        handler.get_next_signature_field_name(signed_path, password=USER_PASSWORD) == "Signature2"
    )

    spec, field_name = handler.prepare_for_additional_signature(
        signed_path,
        SignatureAppearance(visible=True, page="last"),
        password=USER_PASSWORD,
    )
    assert field_name == "Signature2"
    assert spec is not None
    assert spec.sig_field_name == "Signature2"

    with pytest.raises(PDFPasswordRequiredError):
        handler.get_next_signature_field_name(signed_path)


def test_archive_timestamp_warning_only_when_auto_enabled(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(
        monkeypatch,
        ltv_enabled=False,
        archive_ts_enabled=True,
        archive_ts_auto=False,
        tsa_url="",
        archive_ts_tsa_urls=["https://tsa.invalid.example"],
    )
    input_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf")
    output_path = tmp_path / "signed.pdf"

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        password=USER_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert any("archive_ts_auto" in warning for warning in result.warnings)
    assert any("no tsa url" in warning.lower() for warning in result.warnings)
    assert not any("archive timestamp skipped: encrypted" in warning for warning in result.warnings)
    _assert_encrypted_signed(output_path, p12_signer, USER_PASSWORD)


def test_ltv_and_archive_timestamp_skipped_with_warnings_on_encrypted(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(
        monkeypatch,
        ltv_enabled=True,
        ltv_fail_open=True,
        archive_ts_enabled=True,
        archive_ts_auto=True,
        tsa_url="",
        archive_ts_tsa_urls=["https://tsa.invalid.example"],
    )
    input_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf")
    original = input_path.read_bytes()
    output_path = tmp_path / "signed.pdf"

    def forbidden_ltv(*args, **kwargs):
        raise AssertionError("LTV embedding must be skipped for encrypted PDFs")

    class ForbiddenArchiveTimestampManager:
        def __init__(self, *args, **kwargs):
            raise AssertionError("Archive timestamp must be skipped for encrypted PDFs")

    monkeypatch.setattr(PDFSigner, "_extract_cert_chain", forbidden_ltv)
    monkeypatch.setattr(PDFSigner, "_embed_ltv_info", forbidden_ltv)
    monkeypatch.setattr(
        "pdfsigner.core.signer.pdf_signer.ArchiveTimestampManager",
        ForbiddenArchiveTimestampManager,
    )

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        password=USER_PASSWORD,
    )

    assert result.success is True, result.error
    assert "LTV skipped: encrypted PDF" in result.warnings
    assert "Archive timestamp skipped: encrypted PDF" in result.warnings
    assert input_path.read_bytes() == original
    _assert_encrypted_signed(output_path, p12_signer, USER_PASSWORD)


def test_ltv_skip_respects_fail_closed_on_encrypted(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch, ltv_enabled=True, ltv_fail_open=False)
    input_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf")
    original = input_path.read_bytes()
    output_path = tmp_path / "signed.pdf"

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        password=USER_PASSWORD,
        embed_ltv=True,
    )

    assert result.success is False
    assert result.output_path is None
    assert "LTV skipped: encrypted PDF" in result.warnings
    assert "LTV skipped: encrypted PDF" in (result.error or "")
    assert not output_path.exists()
    assert input_path.read_bytes() == original
    _assert_no_temp_outputs(tmp_path)


def test_multipage_visual_stamps_succeed_for_encrypted_pdf(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    input_path = _create_encrypted_pdf(
        tmp_path / "two_pages.pdf",
        rotations=[0, 90],
    )
    original = input_path.read_bytes()
    input_flags = _auth_flags(input_path, USER_PASSWORD)
    output_path = tmp_path / "signed.pdf"
    appearance = SignatureAppearance(visible=True, page="all")

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=appearance,
        password=USER_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert result.output_path == output_path
    assert any("visual-only" in warning.lower() for warning in result.warnings)
    assert input_path.read_bytes() == original
    assert output_path.read_bytes().startswith(original)
    _assert_encrypted_signed(output_path, p12_signer, USER_PASSWORD)
    assert _auth_flags(output_path, USER_PASSWORD) == input_flags
    owner_status, _owner_flags = _auth_flags(output_path, OWNER_PASSWORD)
    assert owner_status is AuthStatus.OWNER
    with fitz.open(output_path) as doc:
        assert doc.needs_pass
        assert doc.authenticate(USER_PASSWORD)
        assert doc.page_count == 2
        assert doc[1].get_images()
    _assert_no_temp_outputs(tmp_path)


def test_single_page_visible_signature_allowed_on_encrypted_pdf(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    input_path = _create_encrypted_pdf(tmp_path / "single_page.pdf", rotations=[0])
    original = input_path.read_bytes()
    output_path = tmp_path / "signed.pdf"
    appearance = SignatureAppearance(visible=True, page="first", width_mm=50, height_mm=20)

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        appearance=appearance,
        password=USER_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert input_path.read_bytes() == original
    _assert_encrypted_signed(output_path, p12_signer, USER_PASSWORD)


def test_mixed_batch_signs_plain_and_encrypted_continues_per_file_failures(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    plain_path = _create_plain_pdf(tmp_path / "plain.pdf")
    ok_path = _create_encrypted_pdf(tmp_path / "enc_ok.pdf")
    bad_path = _create_encrypted_pdf(tmp_path / "enc_bad.pdf")
    originals = {
        plain_path: plain_path.read_bytes(),
        ok_path: ok_path.read_bytes(),
        bad_path: bad_path.read_bytes(),
    }
    monkeypatch.chdir(tmp_path)

    result = BatchManager(signer=p12_signer).sign_batch(
        [plain_path, ok_path, bad_path],
        passwords={Path("enc_ok.pdf"): USER_PASSWORD},
    )

    assert result.total == 3
    assert result.successful == 2
    assert result.failed == 1
    assert result.results[0].success is True
    assert result.results[0].output_path is not None
    assert result.results[0].output_path.exists()
    assert result.results[1].success is True, result.results[1].error
    assert result.results[1].output_path is not None
    assert result.results[1].output_path.exists()
    _assert_encrypted_signed(result.results[1].output_path, p12_signer, USER_PASSWORD)
    assert result.results[2].success is False
    assert result.results[2].output_path is None
    assert "password" in (result.results[2].error or "").lower()
    assert not (tmp_path / "enc_bad_signed.pdf").exists()
    for path, original in originals.items():
        assert path.read_bytes() == original
    _assert_no_temp_outputs(tmp_path)


def test_batch_propagates_encrypted_ltv_and_archive_warnings(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(
        monkeypatch,
        ltv_enabled=True,
        ltv_fail_open=True,
        archive_ts_enabled=True,
        archive_ts_auto=True,
        tsa_url="",
        archive_ts_tsa_urls=["https://tsa.invalid.example"],
    )
    input_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf")

    def forbidden_ltv(*args, **kwargs):
        raise AssertionError("LTV embedding must be skipped for encrypted PDFs")

    class ForbiddenArchiveTimestampManager:
        def __init__(self, *args, **kwargs):
            raise AssertionError("Archive timestamp must be skipped for encrypted PDFs")

    monkeypatch.setattr(PDFSigner, "_extract_cert_chain", forbidden_ltv)
    monkeypatch.setattr(PDFSigner, "_embed_ltv_info", forbidden_ltv)
    monkeypatch.setattr(
        "pdfsigner.core.signer.pdf_signer.ArchiveTimestampManager",
        ForbiddenArchiveTimestampManager,
    )

    result = BatchManager(signer=p12_signer).sign_batch(
        [input_path],
        passwords={input_path.resolve(): USER_PASSWORD},
    )

    assert result.successful == 1
    assert result.failed == 0
    signing_result = result.results[0]
    assert signing_result.success is True, signing_result.error
    assert "LTV skipped: encrypted PDF" in signing_result.warnings
    assert "Archive timestamp skipped: encrypted PDF" in signing_result.warnings
    assert signing_result.output_path is not None
    _assert_encrypted_signed(signing_result.output_path, p12_signer, USER_PASSWORD)
