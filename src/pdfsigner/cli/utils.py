"""
utils.py - Shared CLI utilities

Author: Homero Thompson del Lago del Terror

Shared functions between CLI commands.
"""

import getpass
from pathlib import Path

from loguru import logger

from pdfsigner.core.pdf_security import probe_pdf_access
from pdfsigner.i18n import _


def get_pin_from_user() -> str:
    """Request PIN from console."""
    return getpass.getpass("Enter token PIN: ")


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
