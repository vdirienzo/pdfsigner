"""Real integration tests for mixed batches containing encrypted PDFs."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.crypt import AuthStatus
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.signer.batch_manager import BatchManager
from pdfsigner.core.signer.pdf_signer import PDFSigner
from tests.fixtures.test_certificates import create_basic_pkcs12

OWNER_PASSWORD = "owner-secret"  # noqa: S105
USER_PASSWORD = "user-secret"  # noqa: S105
WRONG_PASSWORD = "wrong-password"  # noqa: S105
OTHER_PASSWORD = "other-password"  # noqa: S105
FIRST_PASSWORD = "first-secret"  # noqa: S105
SECOND_PASSWORD = "second-secret"  # noqa: S105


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
    monkeypatch.setattr("pdfsigner.core.signer.pdf_signer.get_settings", lambda: settings)
    monkeypatch.setattr("pdfsigner.core.signer.stamp_builder.get_settings", lambda: settings)
    return settings


@pytest.fixture(autouse=True)
def _silence_audit(monkeypatch):
    monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
    monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)


@pytest.fixture(scope="module")
def p12_signer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("mixed_encrypted_signer")
    path, password = create_basic_pkcs12(directory / "signer.p12")
    return create_pkcs12_signer(path, password)


def _create_plain_pdf(path: Path, text: str = "Plain document") -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=612, height=792)
        page.insert_text((72, 72), text)
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _create_encrypted_pdf(
    path: Path,
    *,
    owner_password: str = OWNER_PASSWORD,
    user_password: str = USER_PASSWORD,
    permissions: StandardPermissions = StandardPermissions.allow_everything(),
) -> Path:
    writer = PdfFileWriter()
    page = generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): generic.ArrayObject(
                [generic.NumberObject(value) for value in (0, 0, 612, 792)]
            ),
            pdf_name("/Resources"): generic.DictionaryObject(),
        }
    )
    writer.insert_page(page)
    writer.encrypt(owner_password, user_password, perms=permissions)
    with path.open("wb") as output:
        writer.write(output)
    return path


def _auth_status(path: Path, password: str) -> AuthStatus:
    with path.open("rb") as handle:
        reader = PdfFileReader(handle, strict=False)
        return reader.decrypt(password).status


def _assert_encrypted_signatures(
    path: Path,
    signer,
    password: str,
    *,
    expected_count: int,
) -> None:
    assert path.exists()
    context = ValidationContext(trust_roots=[signer.signing_cert])
    with path.open("rb") as handle:
        reader = PdfFileReader(handle, strict=False)
        assert reader.encrypted is True
        auth = reader.decrypt(password)
        assert auth.status in (AuthStatus.USER, AuthStatus.OWNER)
        signatures = list(reader.embedded_regular_signatures)
        assert len(signatures) == expected_count
        for signature in signatures:
            status = validate_pdf_signature(signature, signer_validation_context=context)
            assert status.intact is True
            assert status.valid is True


def test_mixed_batch_plain_encrypted_ok_encrypted_bad(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    signer = PDFSigner(signer=p12_signer)

    plain = _create_plain_pdf(tmp_path / "plain.pdf")
    encrypted_source = _create_encrypted_pdf(tmp_path / "encrypted_source.pdf")
    presigned = tmp_path / "encrypted_presigned.pdf"
    first = signer.sign_pdf(
        encrypted_source,
        output_path=presigned,
        password=USER_PASSWORD,
        embed_ltv=False,
    )
    assert first.success is True, first.error
    presigned_bytes = presigned.read_bytes()

    locked = _create_encrypted_pdf(tmp_path / "locked.pdf", user_password=OTHER_PASSWORD)
    locked_bytes = locked.read_bytes()

    result = BatchManager(signer=p12_signer).sign_batch(
        [plain, presigned, locked],
        passwords={presigned: USER_PASSWORD, locked: WRONG_PASSWORD},
        overwrite=False,
    )

    assert result.total == 3
    assert result.successful == 2
    assert result.failed == 1
    assert result.all_successful is False

    by_input = {item.input_path.resolve(): item for item in result.results}
    assert by_input[plain.resolve()].success is True
    assert by_input[presigned.resolve()].success is True
    assert by_input[locked.resolve()].success is False
    assert "password" in (by_input[locked.resolve()].error or "").lower()

    plain_out = tmp_path / "plain_signed.pdf"
    encrypted_out = tmp_path / "encrypted_presigned_signed.pdf"
    locked_out = tmp_path / "locked_signed.pdf"
    assert plain_out.exists()
    assert encrypted_out.exists()
    assert not locked_out.exists()

    assert presigned.read_bytes() == presigned_bytes
    assert locked.read_bytes() == locked_bytes
    assert encrypted_out.read_bytes().startswith(presigned_bytes)
    _assert_encrypted_signatures(
        encrypted_out,
        p12_signer,
        USER_PASSWORD,
        expected_count=2,
    )
    assert _auth_status(encrypted_out, USER_PASSWORD) is AuthStatus.USER
    assert _auth_status(encrypted_out, OWNER_PASSWORD) is AuthStatus.OWNER
    assert self_encrypted_content(encrypted_out)


def self_encrypted_content(path: Path) -> bool:
    with fitz.open(path) as doc:
        if not doc.needs_pass:
            return False
        if not doc.authenticate(USER_PASSWORD):
            return False
        return doc.page_count == 1


def test_passwords_are_not_reused_across_files_and_keys_are_resolved(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    _patch_settings(monkeypatch)
    monkeypatch.chdir(tmp_path)
    first = _create_encrypted_pdf(tmp_path / "first.pdf", user_password=FIRST_PASSWORD)
    second = _create_encrypted_pdf(tmp_path / "second.pdf", user_password=SECOND_PASSWORD)
    original_second = second.read_bytes()

    # Relative keys must be normalized with resolve(), and a password for
    # first.pdf must never be tried for second.pdf.
    result = BatchManager(signer=p12_signer).sign_batch(
        [Path("first.pdf"), Path("second.pdf")],
        passwords={Path("first.pdf"): FIRST_PASSWORD},
        overwrite=False,
    )

    assert result.successful == 1
    assert result.failed == 1
    by_input = {item.input_path.resolve(): item for item in result.results}
    assert by_input[first.resolve()].success is True
    assert by_input[second.resolve()].success is False
    assert (tmp_path / "first_signed.pdf").exists()
    assert not (tmp_path / "second_signed.pdf").exists()
    assert second.read_bytes() == original_second
    _assert_encrypted_signatures(
        tmp_path / "first_signed.pdf",
        p12_signer,
        FIRST_PASSWORD,
        expected_count=1,
    )
