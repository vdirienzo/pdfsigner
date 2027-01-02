"""
test_pdf_security.py - Unit tests for encrypted PDF authentication and permissions.

Covers unencrypted files, user/owner authentication, failed passwords, empty
user passwords, non-standard and public-key security handlers, and the
permission matrix for filling existing fields versus creating new ones.
"""

from __future__ import annotations

import io
from datetime import UTC, datetime, timedelta

import pytest
from asn1crypto import x509 as asn1_x509
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from pyhanko.pdf_utils import generic, misc
from pyhanko.pdf_utils.crypt import AuthResult, AuthStatus
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PdfFileWriter

from pdfsigner.core.pdf_security import (
    PDFPasswordRequiredError,
    PDFPermissionError,
    authenticate_reader,
    check_signing_permissions,
    probe_pdf_access,
)
from pdfsigner.exceptions import PDFCorruptedError, PDFError, PDFProtectedError


def _new_writer() -> PdfFileWriter:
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
    return writer


def _writer_bytes(writer: PdfFileWriter) -> bytes:
    output = io.BytesIO()
    writer.write(output)
    return output.getvalue()


def _plain_pdf_bytes() -> bytes:
    return _writer_bytes(_new_writer())


def _encrypted_pdf_bytes(
    owner: str = "owner-secret",
    user: str = "user-secret",
    permissions: StandardPermissions = StandardPermissions.allow_everything(),
) -> bytes:
    writer = _new_writer()
    writer.encrypt(owner, user, perms=permissions)
    return _writer_bytes(writer)


@pytest.fixture(scope="module")
def pubkey_encrypted_pdf_bytes() -> bytes:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Recipient")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=1))
        .not_valid_after(datetime.now(UTC) + timedelta(days=30))
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=True,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(private_key, hashes.SHA256())
    )
    recipient = asn1_x509.Certificate.load(certificate.public_bytes(serialization.Encoding.DER))
    writer = _new_writer()
    writer.encrypt_pubkey([recipient])
    return _writer_bytes(writer)


# --- Exception types ---


def test_exception_hierarchy_and_messages() -> None:
    assert issubclass(PDFPasswordRequiredError, PDFProtectedError)
    assert issubclass(PDFPermissionError, PDFProtectedError)
    assert issubclass(PDFPasswordRequiredError, PDFError)
    assert issubclass(PDFPermissionError, PDFError)
    assert not issubclass(PDFPasswordRequiredError, PDFCorruptedError)
    assert not issubclass(PDFPermissionError, PDFCorruptedError)

    missing = PDFPasswordRequiredError()
    assert "password" in str(missing).lower()

    named = PDFPasswordRequiredError("locked.pdf")
    assert "locked.pdf" in str(named)
    assert "password" in str(named).lower()

    denied = PDFPermissionError("form filling is forbidden", filename="locked.pdf")
    assert "locked.pdf" in str(denied)
    assert "form filling is forbidden" in str(denied)
    assert "owner password" in str(denied).lower()

    default_denied = PDFPermissionError()
    assert "permission" in str(default_denied).lower()


# --- Authentication matrix ---


def test_authenticate_reader_unencrypted_returns_none() -> None:
    reader = PdfFileReader(io.BytesIO(_plain_pdf_bytes()))
    assert reader.encrypted is False
    assert authenticate_reader(reader, None) is None
    assert authenticate_reader(reader, "ignored-secret") is None


def test_authenticate_reader_user_password() -> None:
    permissions = StandardPermissions.ALLOW_PRINTING | StandardPermissions.ALLOW_FORM_FILLING
    data = _encrypted_pdf_bytes("owner-secret", "user-secret", permissions)
    reader = PdfFileReader(io.BytesIO(data))

    result = authenticate_reader(reader, "user-secret")

    assert isinstance(result, AuthResult)
    assert result.status is AuthStatus.USER
    assert result.permission_flags == permissions


def test_authenticate_reader_owner_password() -> None:
    permissions = StandardPermissions(0)
    data = _encrypted_pdf_bytes("owner-secret", "user-secret", permissions)
    reader = PdfFileReader(io.BytesIO(data))

    result = authenticate_reader(reader, "owner-secret")

    assert isinstance(result, AuthResult)
    assert result.status is AuthStatus.OWNER
    assert result.permission_flags == permissions


@pytest.mark.parametrize("password", [None, ""])
def test_authenticate_reader_empty_user_password_auto_authenticates(password: str | None) -> None:
    data = _encrypted_pdf_bytes("owner-secret", "")
    reader = PdfFileReader(io.BytesIO(data))

    result = authenticate_reader(reader, password)

    assert isinstance(result, AuthResult)
    assert result.status is AuthStatus.USER


def test_authenticate_reader_empty_user_password_owner_still_owner() -> None:
    data = _encrypted_pdf_bytes("owner-secret", "")
    reader = PdfFileReader(io.BytesIO(data))

    result = authenticate_reader(reader, "owner-secret")

    assert result is not None
    assert result.status is AuthStatus.OWNER


@pytest.mark.parametrize("password", ["wrong-secret", None, ""])
def test_authenticate_reader_failed_password_raises_required(password: str | None) -> None:
    data = _encrypted_pdf_bytes("owner-secret", "user-secret")
    reader = PdfFileReader(io.BytesIO(data))

    with pytest.raises(PDFPasswordRequiredError) as exc_info:
        authenticate_reader(reader, password)

    error = exc_info.value
    assert isinstance(error, PDFProtectedError)
    assert not isinstance(error, PDFPermissionError)
    assert not isinstance(error, PDFCorruptedError)
    assert "password" in str(error).lower()


def test_authenticate_reader_password_error_includes_filename(tmp_path) -> None:
    path = tmp_path / "locked.pdf"
    path.write_bytes(_encrypted_pdf_bytes("owner-secret", "user-secret"))

    with path.open("rb") as stream:
        reader = PdfFileReader(stream)
        with pytest.raises(PDFPasswordRequiredError) as exc_info:
            authenticate_reader(reader, "wrong-secret")

    assert "locked.pdf" in str(exc_info.value)


# --- Non-standard and public-key handlers ---


def test_authenticate_reader_non_standard_handler_raises_protected_error() -> None:
    data = _encrypted_pdf_bytes("owner-secret", "user-secret")
    assert b"/Filter /Standard" in data
    tampered = data.replace(b"/Filter /Standard", b"/Filter /VendorXX")
    assert len(tampered) == len(data)
    reader = PdfFileReader(io.BytesIO(tampered))

    with pytest.raises(PDFProtectedError) as exc_info:
        authenticate_reader(reader, "user-secret")

    error = exc_info.value
    assert type(error) is PDFProtectedError
    assert not isinstance(error, PDFPasswordRequiredError)
    assert not isinstance(error, PDFCorruptedError)
    message = str(error)
    assert "VendorXX" in message
    assert "security handler" in message
    assert "standard password encryption" in message


def test_authenticate_reader_pubkey_handler_raises_protected_error(
    pubkey_encrypted_pdf_bytes: bytes,
) -> None:
    reader = PdfFileReader(io.BytesIO(pubkey_encrypted_pdf_bytes))
    assert reader.encrypted is True

    with pytest.raises(PDFProtectedError) as exc_info:
        authenticate_reader(reader, "user-secret")

    error = exc_info.value
    assert type(error) is PDFProtectedError
    assert not isinstance(error, PDFPasswordRequiredError)
    assert not isinstance(error, PDFCorruptedError)
    message = str(error)
    assert "public-key" in message
    assert "not supported" in message
    assert "password" in message


class _CustomHandler:
    pass


class _UnsupportedHandlerReader:
    encrypted = True

    def __init__(self) -> None:
        self.security_handler = _CustomHandler()

    def decrypt(self, password: str) -> AuthResult:
        raise misc.PdfReadError("Security handler is of type _CustomHandler")


def test_authenticate_reader_unsupported_handler_type_raises_protected_error() -> None:
    reader = _UnsupportedHandlerReader()

    with pytest.raises(PDFProtectedError) as exc_info:
        authenticate_reader(reader, "user-secret")  # type: ignore[arg-type]

    error = exc_info.value
    assert type(error) is PDFProtectedError
    assert not isinstance(error, PDFCorruptedError)
    assert "unsupported security handler" in str(error)
    assert "_CustomHandler" in str(error)


@pytest.mark.parametrize(
    ("error_type", "detail"),
    [
        (misc.PdfReadError, "decryption backend failed"),
        (misc.PdfError, "permission flags tampered"),
    ],
)
def test_authenticate_reader_wraps_pyhanko_pdf_errors(
    monkeypatch: pytest.MonkeyPatch,
    error_type: type[misc.PdfError],
    detail: str,
) -> None:
    data = _encrypted_pdf_bytes("owner-secret", "user-secret")
    reader = PdfFileReader(io.BytesIO(data))

    def _failing_decrypt(self: PdfFileReader, password: str) -> AuthResult:
        raise error_type(detail)

    monkeypatch.setattr(PdfFileReader, "decrypt", _failing_decrypt)

    with pytest.raises(PDFProtectedError) as exc_info:
        authenticate_reader(reader, "user-secret")

    error = exc_info.value
    assert type(error) is PDFProtectedError
    assert not isinstance(error, PDFPasswordRequiredError)
    assert not isinstance(error, PDFCorruptedError)
    assert detail in str(error)


# --- Permission matrix ---


@pytest.mark.parametrize("create_new_field", [False, True])
def test_check_signing_permissions_none_allows(create_new_field: bool) -> None:
    assert check_signing_permissions(None, create_new_field=create_new_field) is None


@pytest.mark.parametrize("create_new_field", [False, True])
def test_check_signing_permissions_owner_allows_restricted_document(
    create_new_field: bool,
) -> None:
    auth = AuthResult(status=AuthStatus.OWNER, permission_flags=StandardPermissions(0))

    assert check_signing_permissions(auth, create_new_field=create_new_field) is None


@pytest.mark.parametrize(
    "permissions",
    [
        StandardPermissions.ALLOW_FORM_FILLING,
        StandardPermissions.ALLOW_ANNOTS_FORM_FILLING,
        StandardPermissions.ALLOW_FORM_FILLING | StandardPermissions.ALLOW_ANNOTS_FORM_FILLING,
        StandardPermissions.allow_everything(),
    ],
)
def test_check_signing_permissions_user_existing_field_allowed(
    permissions: StandardPermissions,
) -> None:
    auth = AuthResult(status=AuthStatus.USER, permission_flags=permissions)

    assert check_signing_permissions(auth, create_new_field=False) is None


@pytest.mark.parametrize(
    "permissions",
    [
        StandardPermissions(0),
        StandardPermissions.ALLOW_PRINTING,
        StandardPermissions.ALLOW_MODIFICATION_GENERIC,
        StandardPermissions.ALLOW_CONTENT_EXTRACTION | StandardPermissions.ALLOW_REASSEMBLY,
    ],
)
def test_check_signing_permissions_user_existing_field_denied(
    permissions: StandardPermissions,
) -> None:
    auth = AuthResult(status=AuthStatus.USER, permission_flags=permissions)

    with pytest.raises(PDFPermissionError) as exc_info:
        check_signing_permissions(auth, create_new_field=False)

    message = str(exc_info.value)
    assert "existing signature field" in message
    assert "owner password" in message.lower()


@pytest.mark.parametrize(
    "permissions",
    [
        StandardPermissions.ALLOW_MODIFICATION_GENERIC,
        StandardPermissions.ALLOW_MODIFICATION_GENERIC | StandardPermissions.ALLOW_FORM_FILLING,
        StandardPermissions.allow_everything(),
    ],
)
def test_check_signing_permissions_user_new_field_allowed(
    permissions: StandardPermissions,
) -> None:
    auth = AuthResult(status=AuthStatus.USER, permission_flags=permissions)

    assert check_signing_permissions(auth, create_new_field=True) is None


@pytest.mark.parametrize(
    "permissions",
    [
        StandardPermissions(0),
        StandardPermissions.ALLOW_FORM_FILLING,
        StandardPermissions.ALLOW_ANNOTS_FORM_FILLING,
        StandardPermissions.ALLOW_PRINTING | StandardPermissions.ALLOW_CONTENT_EXTRACTION,
    ],
)
def test_check_signing_permissions_user_new_field_denied(
    permissions: StandardPermissions,
) -> None:
    auth = AuthResult(status=AuthStatus.USER, permission_flags=permissions)

    with pytest.raises(PDFPermissionError) as exc_info:
        check_signing_permissions(auth, create_new_field=True)

    message = str(exc_info.value)
    assert "new signature field" in message
    assert "ALLOW_MODIFICATION_GENERIC" in message
    assert "owner password" in message.lower()


@pytest.mark.parametrize("create_new_field", [False, True])
def test_check_signing_permissions_user_without_flags_fails_closed(
    create_new_field: bool,
) -> None:
    auth = AuthResult(status=AuthStatus.USER, permission_flags=None)

    with pytest.raises(PDFPermissionError) as exc_info:
        check_signing_permissions(auth, create_new_field=create_new_field)

    assert "standard permission flags" in str(exc_info.value)
    assert not isinstance(exc_info.value, PDFCorruptedError)


def test_check_signing_permissions_failed_status_denied() -> None:
    auth = AuthResult(
        status=AuthStatus.FAILED,
        permission_flags=StandardPermissions.allow_everything(),
    )

    with pytest.raises(PDFPermissionError):
        check_signing_permissions(auth, create_new_field=False)


def test_authenticated_user_permissions_are_enforced_for_real_pdf() -> None:
    data = _encrypted_pdf_bytes(
        "owner-secret",
        "user-secret",
        StandardPermissions.ALLOW_FORM_FILLING,
    )

    user_auth = authenticate_reader(PdfFileReader(io.BytesIO(data)), "user-secret")
    assert user_auth is not None
    assert user_auth.status is AuthStatus.USER
    check_signing_permissions(user_auth, create_new_field=False)
    with pytest.raises(PDFPermissionError):
        check_signing_permissions(user_auth, create_new_field=True)

    owner_auth = authenticate_reader(PdfFileReader(io.BytesIO(data)), "owner-secret")
    assert owner_auth is not None
    assert owner_auth.status is AuthStatus.OWNER
    check_signing_permissions(owner_auth, create_new_field=False)
    check_signing_permissions(owner_auth, create_new_field=True)


def test_authenticated_restricted_user_cannot_sign_real_pdf() -> None:
    data = _encrypted_pdf_bytes("owner-secret", "user-secret", StandardPermissions(0))
    user_auth = authenticate_reader(PdfFileReader(io.BytesIO(data)), "user-secret")

    assert user_auth is not None
    with pytest.raises(PDFPermissionError):
        check_signing_permissions(user_auth, create_new_field=False)
    with pytest.raises(PDFPermissionError):
        check_signing_permissions(user_auth, create_new_field=True)


def test_probe_pdf_access_read_only_accepts_restricted_user_password(tmp_path) -> None:
    path = tmp_path / "restricted.pdf"
    path.write_bytes(_encrypted_pdf_bytes("owner-secret", "user-secret", StandardPermissions(0)))

    signing_probe = probe_pdf_access(path, "user-secret")
    read_probe = probe_pdf_access(path, "user-secret", read_only=True)

    assert signing_probe.state == "owner_required"
    assert read_probe.state == "ok"
    assert read_probe.auth_status == "USER"
    assert read_probe.encrypted is True
    assert read_probe.can_fill_existing_field is False
    assert read_probe.can_create_new_field is False


def test_probe_pdf_access_read_only_still_requires_password(tmp_path) -> None:
    path = tmp_path / "locked.pdf"
    path.write_bytes(_encrypted_pdf_bytes("owner-secret", "user-secret"))

    missing = probe_pdf_access(path, read_only=True)
    wrong = probe_pdf_access(path, "wrong-secret", read_only=True)
    owner = probe_pdf_access(path, "owner-secret", read_only=True)

    assert missing.state == "password_required"
    assert wrong.state == "password_incorrect"
    assert owner.state == "ok"
    assert owner.auth_status == "OWNER"
