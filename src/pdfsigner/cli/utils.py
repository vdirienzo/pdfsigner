"""
utils.py - Shared CLI utilities

Author: Homero Thompson del Lago del Terror

Shared functions between CLI commands.
"""

import getpass
import sys
from pathlib import Path

from loguru import logger

from pdfsigner.core.pdf_security import probe_pdf_access
from pdfsigner.i18n import _


def get_pin_from_user() -> str:
    """Request PIN from console."""
    return getpass.getpass("Enter token PIN: ")


def stdin_is_interactive() -> bool:
    """Return whether stdin is attached to an interactive terminal."""
    isatty = getattr(sys.stdin, "isatty", None)
    if not callable(isatty):
        return False
    try:
        return bool(isatty())
    except (OSError, ValueError):
        return False


def read_password_from_stdin() -> str | None:
    """Read one PDF password line from stdin for ``--password-stdin``.

    The trailing line ending is removed. A blank line or closed stdin is
    treated as no password. Values are never logged.
    """
    try:
        line = sys.stdin.readline()
    except (OSError, ValueError):
        return None
    if not line:
        return None
    password = line.rstrip("\r\n")
    return password or None


def prompt_validation_password(
    path: Path,
    *,
    error_code: str | None = None,
) -> str | None:
    """Ask interactively for a PDF validation password.

    Never prompts in non-TTY mode and never prints or logs the password.
    Returns ``None`` when stdin is not interactive, input is empty or the
    prompt is cancelled.
    """
    if not stdin_is_interactive():
        return None
    if error_code == "password_incorrect":
        print(_("Incorrect PDF password for {}.").format(path.name))
    prompt = _("Enter the password for {} to validate its signatures:").format(path.name)
    try:
        entered = getpass.getpass(f"{prompt} ")
    except (KeyboardInterrupt, EOFError):
        print()
        return None
    return entered or None


def collect_pdf_passwords(
    pdf_files: list[Path],
    *,
    create_new_field: bool = True,
) -> tuple[dict[Path, str], dict[Path, str]]:
    """Prompt once per encrypted PDF for its password using ``getpass``.

    Args:
        pdf_files: PDFs to inspect.
        create_new_field: ``True`` when signing will add a new signature
            field (requires modification permission); ``False`` when filling
            an existing signature field (form-filling permission suffices).

    Returns ``(passwords, failures)`` where ``passwords`` maps resolved PDF
    paths to passwords and ``failures`` maps skipped paths to an
    actionable error. Prompting never uses argv and passwords are never
    logged. A cancelled prompt or empty entry marks only that file failed so
    the rest of the batch can continue.
    """
    passwords: dict[Path, str] = {}
    failures: dict[Path, str] = {}
    for raw_path in pdf_files:
        path = Path(raw_path)
        try:
            key = path.resolve()
        except OSError:
            key = path
        password: str | None = None
        try:
            while True:
                info = probe_pdf_access(path, password, create_new_field=create_new_field)
                if info.state == "ok":
                    if password is not None:
                        passwords[key] = password
                    break
                if info.state in ("unreadable", "unsupported"):
                    break
                if info.state == "owner_required":
                    if password is not None:
                        print(_("The password for {} does not allow signing.").format(path.name))
                    else:
                        print(
                            _("{} opens without a password but does not allow signing.").format(
                                path.name
                            )
                        )
                    prompt = _("Enter the owner password for {}:").format(path.name)
                elif info.state == "password_required":
                    prompt = _("Enter the password for {}:").format(path.name)
                elif info.state == "password_incorrect":
                    print(_("Incorrect PDF password for {}.").format(path.name))
                    prompt = _("Enter the password for {}:").format(path.name)
                else:
                    break
                try:
                    entered = getpass.getpass(f"{prompt} ")
                except (KeyboardInterrupt, EOFError):
                    print()
                    failures[key] = _("Password required")
                    break
                if not entered:
                    failures[key] = _("Password required")
                    break
                password = entered
        finally:
            password = None
    return passwords, failures


def collect_pdf_files(paths: list[Path], recursive: bool = False) -> list[Path]:
    """
    Collect PDF files from paths (files or directories).

    Args:
        paths: List of paths (files or directories)
        recursive: Search recursively in directories

    Returns:
        List of PDF files found
    """
    pdf_files = []

    for path in paths:
        if path.is_file():
            if path.suffix.lower() == ".pdf":
                pdf_files.append(path)
            else:
                logger.warning(f"Ignoring non-PDF file: {path}")
        elif path.is_dir():
            pattern = "**/*.pdf" if recursive else "*.pdf"
            found = list(path.glob(pattern))
            logger.info(f"Found {len(found)} PDFs in {path}")
            pdf_files.extend(found)
        else:
            logger.error(f"Path does not exist: {path}")

    return sorted(set(pdf_files))


MAX_PASSWORD_FILE_BYTES = 64 * 1024


def read_password_file(path: Path, *, max_bytes: int = MAX_PASSWORD_FILE_BYTES) -> str:
    """Read a secret password from a bounded UTF-8 file (never logged).

    Only trailing CR/LF line endings are stripped so passwords containing
    spaces are preserved. Empty files are accepted only as an explicit empty
    password; read/decoding errors raise ``ValueError`` without file content.
    """
    candidate = Path(path)
    try:
        stat_result = candidate.stat()
        if not candidate.is_file():
            raise ValueError("Password file is not a regular file")
        if stat_result.st_size > max_bytes:
            raise ValueError("Password file exceeds the maximum allowed size")
        data = candidate.read_bytes()
    except OSError as exc:
        reason = exc.strerror or str(exc)
        raise ValueError(f"Unable to read password file: {reason}") from exc
    if len(data) > max_bytes:
        raise ValueError("Password file exceeds the maximum allowed size")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("Password file is not valid UTF-8") from exc
    return text.rstrip("\r\n")


def read_pkcs12_password_from_stdin(stream=None) -> str | None:
    """Read one PKCS#12 password line from stdin (preserves empty lines).

    Returns ``None`` only when stdin is closed/EOF without any line.
    """
    source = stream if stream is not None else sys.stdin
    try:
        line = source.readline()
    except (OSError, ValueError):
        return None
    if line == "":
        return None
    return line.rstrip("\r\n")


def _prompt_p12_password(path: Path, getpass_fn=None) -> str:
    prompt = _("Enter the PKCS#12 password for {}:").format(Path(path).name)
    try:
        reader = getpass_fn if getpass_fn is not None else getpass.getpass
        return reader(f"{prompt} ")
    except (KeyboardInterrupt, EOFError):
        raise ValueError("PKCS#12 password entry cancelled") from None


def resolve_pkcs12_password(
    args,
    p12_path: Path,
    *,
    stdin=None,
    getpass_fn=None,
) -> str:
    """Resolve the PKCS#12 password from a file, stdin, or a tty prompt.

    Multiple explicit sources are rejected. The password is never taken from
    command-line arguments and is never included in error messages/logs.
    """
    password_file = getattr(args, "password_file", None)
    use_stdin = bool(getattr(args, "password_stdin", False))
    if password_file is not None and use_stdin:
        raise ValueError(
            "Use only one PKCS#12 password source: --password-file or --password-stdin"
        )
    if password_file is not None:
        return read_password_file(Path(password_file))
    if use_stdin:
        password = read_pkcs12_password_from_stdin(stdin)
        if password is None:
            raise ValueError("No PKCS#12 password was provided on standard input")
        return password
    if stdin is None:
        interactive = stdin_is_interactive()
    else:
        isatty = getattr(stdin, "isatty", None)
        try:
            interactive = bool(isatty()) if callable(isatty) else False
        except (OSError, ValueError):
            interactive = False
    if not interactive:
        raise ValueError(
            "A PKCS#12 password is required: use --password-file, --password-stdin, "
            "or run in an interactive terminal"
        )
    return _prompt_p12_password(Path(p12_path), getpass_fn=getpass_fn)
