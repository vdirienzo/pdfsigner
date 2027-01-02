"""
pdf_security.py - Password authentication and permissions for encrypted PDFs.

Provides the shared entry point for authenticating pyHanko readers with a user
or owner password and for checking whether signing operations are allowed by
the standard PDF permission flags. Passwords are never stored or logged.
"""

from __future__ import annotations

from dataclasses import dataclass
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


def get_signing_permission_capabilities(
    auth_result: AuthResult | None,
) -> tuple[bool, bool]:
    """Return ``(can_fill_existing_field, can_create_new_field)``.

    ``auth_result=None`` means an unencrypted PDF, and owner authentication
    grants every permission. Unknown or unsupported permission data fails
    closed.
    """
    if auth_result is None or auth_result.status == AuthStatus.OWNER:
        return True, True
    if auth_result.status != AuthStatus.USER:
        return False, False

    permissions = auth_result.permission_flags
    if not isinstance(permissions, StandardPermissions):
        return False, False

    can_fill = (
        StandardPermissions.ALLOW_FORM_FILLING in permissions
        or StandardPermissions.ALLOW_ANNOTS_FORM_FILLING in permissions
    )
    can_create = StandardPermissions.ALLOW_MODIFICATION_GENERIC in permissions
    return can_fill, can_create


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


@dataclass(frozen=True)
class PdfAccessInfo:
    """Result of a read-only PDF password/permission probe.

    ``state`` is one of:

    - ``ok``: the document can be opened and signed with the supplied password
      (or no password is needed).
    - ``password_required``: an encrypted document needs a password and none
      was supplied (the empty password was tried first).
    - ``password_incorrect``: a password was supplied but did not authenticate.
    - ``owner_required``: the supplied user password opened the document but
      its permissions do not allow signing; the owner password is needed.
    - ``unsupported``: public-key or non-standard security handler.
    - ``unreadable``: the file is missing, corrupt or not a PDF.
    """

    path: Path
    encrypted: bool
    state: str
    auth_status: str | None = None
    detail: str = ""
    can_fill_existing_field: bool | None = None
    can_create_new_field: bool | None = None

    @property
    def needs_password_prompt(self) -> bool:
        """True when the user should be asked for a password or owner password."""
        return self.state in ("password_required", "password_incorrect", "owner_required")


def probe_pdf_access(
    pdf_path: Path | str,
    password: str | None = None,
    *,
    create_new_field: bool = True,
    read_only: bool = False,
) -> PdfAccessInfo:
    """Inspect a PDF's encryption, authentication and signing permission state.

    The probe is read-only and never modifies the document. ``password=None``
    automatically tries the empty password so encrypted files with an empty
    user password are usable without prompting. When ``read_only`` is true,
    signing permissions are not required: any authenticated user or owner
    password is accepted and ``owner_required`` is never reported. Passwords
    are never logged or stored in the returned object.
    """
    path = Path(pdf_path)
    try:
        with path.open("rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            try:
                encrypted = bool(reader.encrypted) or "/Encrypt" in reader.trailer
            except (misc.PdfError, KeyError, ValueError) as exc:
                return PdfAccessInfo(
                    path=path,
                    encrypted=True,
                    state="unsupported",
                    detail=str(exc),
                )

            if not encrypted:
                try:
                    if reader.root is None:
                        return PdfAccessInfo(
                            path=path,
                            encrypted=False,
                            state="unreadable",
                            detail="PDF has no document catalog",
                        )
                except (misc.PdfError, KeyError, ValueError) as exc:
                    return PdfAccessInfo(
                        path=path,
                        encrypted=False,
                        state="unreadable",
                        detail=str(exc),
                    )
                return PdfAccessInfo(
                    path=path,
                    encrypted=False,
                    state="ok",
                    can_fill_existing_field=True,
                    can_create_new_field=True,
                )

            try:
                auth_result = authenticate_reader(reader, password)
            except PDFPasswordRequiredError:
                state = "password_required" if password is None else "password_incorrect"
                return PdfAccessInfo(path=path, encrypted=True, state=state)
            except PDFProtectedError as exc:
                return PdfAccessInfo(
                    path=path,
                    encrypted=True,
                    state="unsupported",
                    detail=str(exc),
                )

            can_fill, can_create = get_signing_permission_capabilities(auth_result)
            auth_status = None
            if auth_result is not None:
                auth_status = getattr(auth_result.status, "name", str(auth_result.status))

            if not read_only:
                try:
                    check_signing_permissions(auth_result, create_new_field=create_new_field)
                except PDFPermissionError as exc:
                    return PdfAccessInfo(
                        path=path,
                        encrypted=True,
                        state="owner_required",
                        auth_status=auth_status,
                        detail=str(exc),
                        can_fill_existing_field=can_fill,
                        can_create_new_field=can_create,
                    )

            return PdfAccessInfo(
                path=path,
                encrypted=True,
                state="ok",
                auth_status=auth_status,
                can_fill_existing_field=can_fill,
                can_create_new_field=can_create,
            )
    except OSError as exc:
        return PdfAccessInfo(
            path=path,
            encrypted=False,
            state="unreadable",
            detail=str(exc),
        )
    except Exception as exc:  # noqa: BLE001 - probe must classify malformed files
        return PdfAccessInfo(
            path=path,
            encrypted=False,
            state="unreadable",
            detail=str(exc),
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
