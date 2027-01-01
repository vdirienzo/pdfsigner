"""
pdf_security.py - Password authentication and permissions for encrypted PDFs.

Provides the shared entry point for authenticating pyHanko readers with a user
or owner password and for checking whether signing operations are allowed by
the standard PDF permission flags. Passwords are never stored or logged.
"""

from __future__ import annotations

from pathlib import Path

from pyhanko.pdf_utils import misc
from pyhanko.pdf_utils.crypt import (
    AuthResult,
    AuthStatus,
    PubKeySecurityHandler,
    StandardSecurityHandler,
)
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.reader import PdfFileReader

from pdfsigner.exceptions import PDFError, PDFProtectedError


class PDFPasswordRequiredError(PDFProtectedError):
    """Raised when an encrypted PDF cannot be authenticated with the password."""

    def __init__(self, filename: str | None = None) -> None:
        subject = f"File '{filename}'" if filename else "PDF"
        PDFError.__init__(
            self,
            f"{subject} is encrypted and requires a valid password (user or owner password)",
        )


class PDFPermissionError(PDFProtectedError):
    """Raised when the authenticated PDF permissions do not allow signing."""

    def __init__(
        self,
        reason: str | None = None,
        *,
        filename: str | None = None,
    ) -> None:
        subject = f"File '{filename}'" if filename else "PDF"
        detail = reason or "the document permissions do not allow signing"
        PDFError.__init__(
            self,
            f"{subject} cannot be signed: {detail}. Use the owner password to sign this document.",
        )


def _reader_filename(reader: PdfFileReader) -> str | None:
    """Best-effort extraction of the file name backing a reader."""
    stream = getattr(reader, "stream", None)
    name = getattr(stream, "name", None)
    if isinstance(name, (str, Path)):
        return Path(name).name
    return None


def _protected_error(message: str) -> PDFProtectedError:
    """Build a PDFProtectedError carrying an actionable message.

    The shared PDFProtectedError constructor only accepts a filename and
    formats a generic message. Keep the exact exception type expected by
    callers while still explaining what failed.
    """
    error = PDFProtectedError("")
    error.args = (message,)
    return error


def authenticate_reader(
    reader: PdfFileReader,
    password: str | None,
) -> AuthResult | None:
    """Authenticate an encrypted PDF reader using a password.

    Args:
        reader: Open pyHanko reader. On success its encryption state remains
            authenticated for subsequent operations.
        password: User or owner password. ``None`` and ``""`` both try the
            empty password, which is valid for PDFs with an empty user
            password.

    Returns:
        ``None`` when the PDF is not encrypted, otherwise the successful
        :class:`~pyhanko.pdf_utils.crypt.AuthResult` with the authenticated
        status and permission flags.

    Raises:
        PDFPasswordRequiredError: The PDF is encrypted and the supplied
            password did not authenticate as user or owner.
        PDFProtectedError: The PDF uses a public-key or non-standard security
            handler, or its encryption settings could not be processed.
    """
    filename = _reader_filename(reader)
    subject = f"File '{filename}'" if filename else "PDF"

    try:
        encrypted = reader.encrypted
    except (misc.PdfError, KeyError, ValueError) as exc:
        raise _protected_error(
            f"{subject} cannot be opened: unsupported security handler or "
            f"malformed encryption settings ({exc}); only standard password "
            "encryption is supported"
        ) from exc

    if not encrypted:
        return None

    try:
        auth_result = reader.decrypt(password or "")
    except (misc.PdfError, KeyError, ValueError) as exc:
        handler = None
        try:
            handler = getattr(reader, "security_handler", None)
        except (misc.PdfError, KeyError, ValueError):
            handler = None

        if isinstance(handler, PubKeySecurityHandler):
            raise _protected_error(
                f"{subject} is encrypted with public-key (certificate) security, "
                "which is not supported for password authentication; decrypt "
                "the PDF with the recipient certificate first"
            ) from exc
        if handler is not None and not isinstance(handler, StandardSecurityHandler):
            raise _protected_error(
                f"{subject} uses an unsupported security handler "
                f"({type(handler).__name__}); only standard password encryption "
                "is supported"
            ) from exc
        raise _protected_error(
            f"{subject} could not be authenticated: unsupported security handler "
            f"or malformed encryption settings ({exc}); only standard password "
            "encryption is supported"
        ) from exc

    if auth_result.status == AuthStatus.FAILED:
        raise PDFPasswordRequiredError(filename)

    return auth_result


def check_signing_permissions(
    auth_result: AuthResult | None,
    *,
    create_new_field: bool,
) -> None:
    """Verify that the authenticated permissions allow signing.

    Args:
        auth_result: Result returned by :func:`authenticate_reader`. ``None``
            means the PDF is unencrypted, so signing is allowed.
        create_new_field: ``True`` when signing adds a new signature field,
            ``False`` when filling an existing field or annotation.

    Raises:
        PDFPermissionError: The authenticated user lacks the required standard
            PDF permission.
    """
    if auth_result is None or auth_result.status == AuthStatus.OWNER:
        return

    if auth_result.status != AuthStatus.USER:
        raise PDFPermissionError("the PDF is not authenticated as a user or owner")

    permissions = auth_result.permission_flags
    if not isinstance(permissions, StandardPermissions):
        raise PDFPermissionError(
            "the PDF security handler does not expose standard permission flags"
        )

    if create_new_field:
        if StandardPermissions.ALLOW_MODIFICATION_GENERIC not in permissions:
            raise PDFPermissionError(
                "creating a new signature field requires the ALLOW_MODIFICATION_GENERIC permission"
            )
        return

    if (
        StandardPermissions.ALLOW_FORM_FILLING not in permissions
        and StandardPermissions.ALLOW_ANNOTS_FORM_FILLING not in permissions
    ):
        raise PDFPermissionError(
            "filling an existing signature field requires "
            "the ALLOW_FORM_FILLING or ALLOW_ANNOTS_FORM_FILLING permission"
        )


def count_regular_signatures(reader: PdfFileReader) -> int:
    """Count embedded regular ``/Sig`` signatures using a reader.

    The caller is responsible for authenticating encrypted readers with
    :func:`authenticate_reader` before calling this helper. Document
    timestamps (``/DocTimeStamp``) are not counted as regular signatures.
    """
    return len(list(reader.embedded_regular_signatures))


def is_encrypted_pdf(pdf_path: Path | str) -> bool:
    """Return whether a PDF declares ``/Encrypt`` encryption without modifying it.

    This performs a read-only check and does not require (or attempt) password
    authentication. It is safe to use before deciding whether an operation
    would need to rewrite a decrypted copy of the document. Unreadable or
    malformed files conservatively report ``False`` here; callers validating a
    PDF surface those errors separately.
    """
    try:
        with open(pdf_path, "rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            if "/Encrypt" in reader.trailer:
                return True
            return bool(reader.encrypted)
    except Exception:
        return False
