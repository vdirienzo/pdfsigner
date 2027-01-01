"""Unit tests for password-aware analysis and encrypted signing helpers."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import fitz
import pytest
from PIL import Image
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import IndirectObject, pdf_name
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign.fields import SigFieldSpec

from pdfsigner.core.pdf_analyzer.content_analyzer import ContentAnalyzer
from pdfsigner.core.pdf_security import (
    PDFPasswordRequiredError,
    authenticate_reader,
    count_regular_signatures,
)
from pdfsigner.core.signer.batch_manager import BatchManager
from pdfsigner.core.signer.pdf_signer import (
    PDFSigner,
    SignatureAppearance,
    SigningResult,
)
from pdfsigner.core.signer.signature_field import StampPosition
from pdfsigner.core.signer.signing_pipeline import (
    _ensure_indirect_encrypt,
    _get_target_page_rotation,
    preprocess_pdf_with_stamps,
)
from pdfsigner.core.signer.stamp_builder import add_visual_stamps_to_pdf
from pdfsigner.exceptions import PDFCorruptedError, PDFProtectedError, SigningError

OWNER_PASSWORD = "owner-secret"  # noqa: S105
USER_PASSWORD = "user-secret"  # noqa: S105
WRONG_PASSWORD = "wrong-password"  # noqa: S105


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


def _create_fitz_encrypted_pdf(
    path: Path,
    *,
    owner_password: str = OWNER_PASSWORD,
    user_password: str = USER_PASSWORD,
    text: str = "Encrypted document content",
) -> Path:
    doc = fitz.open()
    page = doc.new_page(width=612, height=792)
    page.insert_text((72, 72), text)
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


def test_content_analyzer_authenticates_encrypted_pdf_read_only(tmp_path: Path) -> None:
    pdf_path = _create_fitz_encrypted_pdf(tmp_path / "encrypted.pdf", text="Visible text")
    original = pdf_path.read_bytes()

    with ContentAnalyzer(pdf_path, password=USER_PASSWORD) as analyzer:
        assert analyzer.page_count == 1
        page_info = analyzer.analyze_page(0)
        assert page_info.width == 612
        assert page_info.height == 792
        assert page_info.text_blocks, "expected decrypted text blocks"

    assert analyzer._password is None
    assert pdf_path.read_bytes() == original


@pytest.mark.parametrize("password", [None, "", WRONG_PASSWORD])
def test_content_analyzer_rejects_missing_or_wrong_password(
    tmp_path: Path, password: str | None
) -> None:
    pdf_path = _create_fitz_encrypted_pdf(tmp_path / "encrypted.pdf")
    original = pdf_path.read_bytes()

    with pytest.raises(PDFPasswordRequiredError):
        with ContentAnalyzer(pdf_path, password=password):
            pass

    assert pdf_path.read_bytes() == original


def test_get_target_page_rotation_authenticates_encrypted_pdf(tmp_path: Path) -> None:
    pdf_path = _create_encrypted_pdf(tmp_path / "rotated.pdf", rotations=[0, 90])
    field_spec = SigFieldSpec(
        sig_field_name="Signature1",
        on_page=1,
        box=(10, 10, 110, 60),
    )

    assert _get_target_page_rotation(pdf_path, field_spec, password=USER_PASSWORD) == 90

    with pytest.raises(PDFPasswordRequiredError):
        _get_target_page_rotation(pdf_path, field_spec)
    with pytest.raises(PDFPasswordRequiredError):
        _get_target_page_rotation(pdf_path, field_spec, password=WRONG_PASSWORD)


def test_preprocess_pdf_with_stamps_rejects_encrypted_pdf(tmp_path: Path) -> None:
    pdf_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf", rotations=[0, 90])
    original = pdf_path.read_bytes()
    stamps = [StampPosition(page=1, x=10, y=10, width=100, height=50)]

    with pytest.raises(SigningError) as exc_info:
        preprocess_pdf_with_stamps(
            pdf_path,
            stamps,
            None,
            "Test Signer",
            SignatureAppearance(visible=True, page="all"),
            "Test Org",
            password=USER_PASSWORD,
        )

    message = str(exc_info.value).lower()
    assert "multi-page" in message
    assert "encrypted" in message
    assert pdf_path.read_bytes() == original


def test_add_visual_stamps_to_pdf_refuses_encrypted_rewrite(tmp_path: Path) -> None:
    pdf_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf")
    original = pdf_path.read_bytes()
    output_path = tmp_path / "stamped.pdf"
    stamp_image = tmp_path / "stamp.png"
    Image.new("RGB", (20, 10), (255, 0, 0)).save(stamp_image)
    stamps = [StampPosition(page=0, x=10, y=10, width=100, height=50)]

    with pytest.raises(SigningError):
        add_visual_stamps_to_pdf(pdf_path, output_path, stamps, stamp_image)

    assert pdf_path.read_bytes() == original
    assert not output_path.exists()


class _FakeWriter:
    def __init__(self, encrypt_obj) -> None:
        self._encrypt = encrypt_obj
        self.added = None

    def add_object(self, obj):
        self.added = obj
        return IndirectObject(42, 0, MagicMock())


def test_ensure_indirect_encrypt_registers_direct_dictionary() -> None:
    direct = generic.DictionaryObject({pdf_name("/Filter"): pdf_name("/Standard")})
    writer = _FakeWriter(direct)

    _ensure_indirect_encrypt(writer)

    assert isinstance(writer._encrypt, IndirectObject)
    assert writer._encrypt.idnum == 42
    assert writer.added is direct


def test_ensure_indirect_encrypt_keeps_existing_indirect_reference() -> None:
    existing = IndirectObject(5, 0, MagicMock())
    writer = _FakeWriter(existing)

    _ensure_indirect_encrypt(writer)

    assert writer._encrypt is existing
    assert writer.added is None


class _MalformedEncryptionReader:
    def __init__(self, error: Exception) -> None:
        self._error = error

    @property
    def encrypted(self) -> bool:
        raise self._error


@pytest.mark.parametrize("error", [KeyError("/V"), ValueError("bad key length")])
def test_authenticate_reader_wraps_malformed_encryption_settings(error: Exception) -> None:
    reader = _MalformedEncryptionReader(error)

    with pytest.raises(PDFProtectedError) as exc_info:
        authenticate_reader(reader, USER_PASSWORD)  # type: ignore[arg-type]

    assert not isinstance(exc_info.value, PDFCorruptedError)
    assert "malformed encryption settings" in str(exc_info.value).lower()
    assert not isinstance(exc_info.value, PDFPasswordRequiredError)


@pytest.mark.parametrize("error_type", [KeyError, ValueError])
def test_authenticate_reader_wraps_decrypt_encryption_dict_errors(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    error_type: type[Exception],
) -> None:
    pdf_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf")
    from pyhanko.pdf_utils.reader import PdfFileReader

    with pdf_path.open("rb") as handle:
        reader = PdfFileReader(handle, strict=False)

        def failing_decrypt(self, password):
            raise error_type("malformed encryption dictionary")

        monkeypatch.setattr(PdfFileReader, "decrypt", failing_decrypt)
        with pytest.raises(PDFProtectedError) as exc_info:
            authenticate_reader(reader, USER_PASSWORD)

    assert not isinstance(exc_info.value, PDFCorruptedError)
    assert not isinstance(exc_info.value, PDFPasswordRequiredError)
    assert "malformed encryption settings" in str(exc_info.value).lower()


def test_validate_pdf_reports_unsupported_handler_as_protected(tmp_path: Path) -> None:
    writer = PdfFileWriter()
    writer.insert_page(_create_page())
    writer.encrypt(OWNER_PASSWORD, USER_PASSWORD)
    data_path = tmp_path / "standard.pdf"
    with data_path.open("wb") as output:
        writer.write(output)
    data = data_path.read_bytes()
    tampered = data.replace(b"/Filter /Standard", b"/Filter /VendorXX")
    assert len(tampered) == len(data)
    tampered_path = tmp_path / "tampered.pdf"
    tampered_path.write_bytes(tampered)

    signer = PDFSigner(MagicMock())
    with pytest.raises(PDFProtectedError) as exc_info:
        signer._validate_pdf(tampered_path)

    assert not isinstance(exc_info.value, PDFCorruptedError)
    assert "security handler" in str(exc_info.value).lower()


def test_validate_pdf_requires_password_for_encrypted_pdf(tmp_path: Path) -> None:
    pdf_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf")
    signer = PDFSigner(MagicMock())

    with pytest.raises(PDFPasswordRequiredError):
        signer._validate_pdf(pdf_path)
    with pytest.raises(PDFPasswordRequiredError):
        signer._validate_pdf(pdf_path, WRONG_PASSWORD)


def test_count_regular_signatures_uses_reader(tmp_path: Path) -> None:
    pdf_path = _create_encrypted_pdf(tmp_path / "encrypted.pdf")

    from pyhanko.pdf_utils.reader import PdfFileReader

    with pdf_path.open("rb") as handle:
        reader = PdfFileReader(handle, strict=False)
        from pdfsigner.core.pdf_security import authenticate_reader

        authenticate_reader(reader, USER_PASSWORD)
        assert count_regular_signatures(reader) == 0


def test_batch_manager_matches_resolved_per_file_passwords_without_reuse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    first_pdf = tmp_path / "first.pdf"
    second_pdf = tmp_path / "second.pdf"
    first_pdf.write_bytes(b"%PDF-1.4 first")
    second_pdf.write_bytes(b"%PDF-1.4 second")
    monkeypatch.chdir(tmp_path)
    captured: list[str | None] = []
    secret = "only-first-secret"  # noqa: S105

    def fake_sign(input_path, **kwargs):
        captured.append(kwargs["password"])
        return SigningResult(
            success=True,
            input_path=Path(input_path),
            output_path=tmp_path / f"{Path(input_path).stem}_signed.pdf",
        )

    manager = BatchManager(MagicMock())
    with patch.object(manager, "_get_signer") as mock_get_signer:
        mock_signer = MagicMock()
        mock_signer.sign_pdf.side_effect = fake_sign
        mock_get_signer.return_value = mock_signer

        result = manager.sign_batch(
            [first_pdf, second_pdf],
            passwords={Path("first.pdf"): secret},
        )

    assert result.successful == 2
    assert result.failed == 0
    assert captured == [secret, None]


def test_batch_manager_sign_batch_keyword_order_matches_contract() -> None:
    import inspect

    parameters = list(inspect.signature(BatchManager.sign_batch).parameters)
    assert parameters[-3:] == ["field_name", "passwords", "overwrite"]
