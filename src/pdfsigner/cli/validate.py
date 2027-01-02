"""
validate.py - CLI validation command

Author: Homero Thompson del Lago del Terror

Implements the 'validate' command to validate PDF signatures.
"""

import argparse
from collections import Counter

from loguru import logger

from pdfsigner.cli.utils import (
    collect_pdf_files,
    prompt_validation_password,
    read_password_from_stdin,
)
from pdfsigner.core.validator.pdf_validator import PDFValidator, SignatureStatus


def cmd_validate(args: argparse.Namespace) -> int:
    """Validation command."""
    pdf_files = collect_pdf_files(args.files, args.recursive)

    if not pdf_files:
        logger.error("No PDF files to validate")
        return 1

    password_from_stdin = bool(getattr(args, "password_stdin", False))
    shared_password = read_password_from_stdin() if password_from_stdin else None

    validator = PDFValidator()
    all_valid = True
    total_signatures = 0

    for pdf_path in pdf_files:
        password = shared_password
        result = validator.validate(pdf_path, password=password)
        while result.error_code in ("password_required", "password_incorrect"):
            if password_from_stdin:
                break
            entered = prompt_validation_password(pdf_path, error_code=result.error_code)
            if entered is None:
                break
            password = entered
            result = validator.validate(pdf_path, password=password)
        password = None

        if result.error:
            print(f"✗ {pdf_path.name}: Error - {result.error}")
            all_valid = False
            continue

        if not result.is_signed:
            print(f"○ {pdf_path.name}: No signatures")
            continue

        total_signatures += result.signature_count

        if result.all_trusted:
            print(f"✓ {pdf_path.name}: {result.signature_count} valid and trusted signature(s)")
        else:
            status_counts = Counter(sig.status.value for sig in result.signatures)
            status_summary = ", ".join(
                f"{count} {status}" for status, count in status_counts.items()
            )
            print(
                f"⚠ {pdf_path.name}: {result.signature_count} signature(s) "
                f"({status_summary or 'not trusted'})"
            )
            all_valid = False

        # Show details if verbose
        if args.verbose:
            for sig in result.signatures:
                if sig.status == SignatureStatus.VALID:
                    status_icon = "✓"
                elif sig.status in (
                    SignatureStatus.INTACT_UNTRUSTED,
                    SignatureStatus.INDETERMINATE,
                    SignatureStatus.UNKNOWN,
                ):
                    status_icon = "⚠"
                else:
                    status_icon = "✗"
                ts_info = ""
                if sig.timestamp_trusted and sig.signing_time:
                    ts_info = f" ({sig.signing_time.strftime('%d/%m/%Y %H:%M')})"
                print(
                    f"    {status_icon} {sig.signer_name} "
                    f"[{sig.status.value}]{ts_info}: {sig.status_message}"
                )

    shared_password = None
    print(f"\nTotal: {len(pdf_files)} file(s), {total_signatures} signature(s)")
    return 0 if all_valid else 1
