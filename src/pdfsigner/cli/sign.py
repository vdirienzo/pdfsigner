"""
sign.py - CLI signature command

Author: Homero Thompson del Lago del Terror

Implements the 'sign' command for PDF signing.
Supports real mode and dry-run.
"""

import argparse
from pathlib import Path

from loguru import logger

from pdfsigner.cli.utils import collect_pdf_files, collect_pdf_passwords, get_pin_from_user
from pdfsigner.config.settings import get_settings
from pdfsigner.core.audit import AuditEventType, get_audit_logger
from pdfsigner.core.phi import get_phi_scanner
from pdfsigner.core.signer.appearance_defaults import appearance_from_settings
from pdfsigner.core.signer.batch_manager import BatchManager
from pdfsigner.core.signer.lta_handler import create_lta_handler_from_settings
from pdfsigner.core.token.cert_selector import CertificateSelector
from pdfsigner.core.token.nss_handler import NSSHandler
from pdfsigner.core.validator.post_sign import (
    VERIFICATION_SKIP_REASONS,
    format_verification_skip_reason,
)
from pdfsigner.exceptions import PDFSignerError
from pdfsigner.i18n import _ as translate

# Global flag for dry-run (set from main.py)
_dry_run_mode = False


def set_dry_run_mode(enabled: bool) -> None:
    """Enable/disable dry-run mode globally."""
    global _dry_run_mode
    _dry_run_mode = enabled


def cmd_sign(args: argparse.Namespace) -> int:
    """Signature command."""
    try:
        pdf_files = collect_pdf_files(args.files, args.recursive)

        if not pdf_files:
            logger.error("No PDF files to sign")
            return 1

        logger.info(f"Files to sign: {len(pdf_files)}")

        # Determine if we're in dry-run mode
        dry_run = _dry_run_mode or get_settings().dry_run

        if dry_run:
            return _sign_dry_run(args, pdf_files)
        else:
            return _sign_real(args, pdf_files)

    except PDFSignerError as e:
        logger.error(f"Error: {e}")
        return 1
    except KeyboardInterrupt:
        print("\nCancelled")
        return 130


def _sign_dry_run(args: argparse.Namespace, pdf_files: list[Path]) -> int:
    """Sign in simulation mode (dry-run)."""
    from pdfsigner.core.mock import MockBatchManager, MockNSSHandler, create_mock_certificate

    print("\n" + "=" * 60)
    print("⚠️  DRY-RUN MODE - SIMULATION WITHOUT REAL TOKEN")
    print("=" * 60)
    print("Files will be copied with _signed suffix")
    print("but will NOT contain real digital signature.\n")

    logger.info("[DRY-RUN] Simulating token connection...")
    nss_handler = MockNSSHandler()
    nss_handler.initialize()

    tokens = nss_handler.get_available_tokens()
    logger.info(f"[DRY-RUN] Simulated token: {tokens[0]}")
    nss_handler.connect_token()

    print("[DRY-RUN] Enter any PIN with 4+ digits to simulate:")
    pin = get_pin_from_user()
    nss_handler.authenticate(pin)
    logger.info("[DRY-RUN] Simulated authentication successful")

    certs = nss_handler.get_certificates()
    cert = certs[0] if certs else create_mock_certificate()
    print(f"\n[DRY-RUN] Using simulated certificate: {cert.display_name}")

    appearance = _resolve_cli_appearance(args)
    page = appearance.page
    qr_enabled = appearance.qr_enabled
    visible = appearance.visible
    batch_manager = MockBatchManager()

    if getattr(args, "qr_code", None) and not getattr(args, "visible", None):
        print("[DRY-RUN] QR code requires visible signature, enabling --visible")

    def progress_callback(progress):
        pct = progress.percentage
        current = progress.current_file or "Completed"
        status = f"[{progress.status}]" if progress.status else ""
        print(f"\r[DRY-RUN] [{pct:5.1f}%] {current:<40} {status}", end="", flush=True)

    overwrite = True if getattr(args, "overwrite", False) else None
    # Dry-run never prompts for PDF passwords and never decrypts encrypted
    # inputs; MockBatchManager copies encrypted files as-is with a warning.
    signable_files = list(pdf_files)

    print()
    result = batch_manager.sign_batch(
        files=signable_files,
        pin=pin,
        visible=visible,
        page=page,
        qr_enabled=qr_enabled,
        appearance=appearance,
        template_override=appearance.template,
        progress_callback=progress_callback,
        field_name=getattr(args, "field", None),
        passwords={},
        overwrite=overwrite,
    )
    print()

    nss_handler.close()

    print("\n" + "-" * 60)
    _print_result_verification(result)
    _print_result_warnings(result)
    if result.all_successful:
        print(f"✓ [DRY-RUN] {result.successful} file(s) copied with _signed suffix")
        print("\n⚠️  Note: Files are NOT actually signed.")
        print("   Copies were created to simulate the process.")
        return 0
    else:
        print(f"[DRY-RUN] {result.successful} copied, {result.failed} failed")
        for path, error in result.get_failed_files():
            print(f"  ✗ {path.name}: {error}")
        return 1


def _scan_phi_for_files(files: list[Path], skip_confirmation: bool = False) -> bool:
    """
    Scan files for PHI and ask for confirmation if detected.

    Args:
        files: List of PDF files to scan
        skip_confirmation: If True, skip user confirmation

    Returns:
        True if should proceed with signing, False to abort
    """
    scanner = get_phi_scanner()
    audit_logger = get_audit_logger()
    total_phi_count = 0
    files_with_phi = []

    print("\n" + "=" * 60)
    print("🔍 Scanning for Protected Health Information (PHI)")
    print("=" * 60 + "\n")

    for pdf_file in files:
        print(f"Scanning: {pdf_file.name}...", end=" ", flush=True)
        result = scanner.scan_pdf(pdf_file)

        if result.error:
            print(f"⚠️  Error: {result.error}")
            continue

        if result.has_phi:
            print(f"⚠️  PHI detected ({result.total_matches} matches)")
            files_with_phi.append((pdf_file, result))
            total_phi_count += result.total_matches

            # Log PHI types detected
            for phi_type, count in result.by_type.items():
                print(f"    - {phi_type}: {count} matches")
        else:
            print("✓ No PHI detected")

    if not files_with_phi:
        print("\n✓ No PHI detected in any files. Safe to proceed.\n")
        return True

    # Display summary
    print("\n" + "=" * 60)
    print("⚠️  WARNING: PHI DETECTED")
    print("=" * 60)
    print(f"Files with PHI: {len(files_with_phi)}/{len(files)}")
    print(f"Total PHI instances: {total_phi_count}")
    print(f"Overall confidence: {files_with_phi[0][1].overall_confidence.value}")
    print("\nPHI Types detected:")
    all_types: dict[str, int] = {}
    for _, result in files_with_phi:
        for phi_type, count in result.by_type.items():
            all_types[phi_type] = all_types.get(phi_type, 0) + count
    for phi_type, count in sorted(all_types.items()):
        print(f"  - {phi_type}: {count}")

    # Log audit event
    from pdfsigner.core.audit.audit_event import AuditEvent

    audit_logger.log_event(
        AuditEvent(
            event_type=AuditEventType.PHI_DETECTED,
            user_id="cli-user",
            details={
                "files_scanned": len(files),
                "files_with_phi": len(files_with_phi),
                "total_matches": total_phi_count,
                "phi_types": list(all_types.keys()),
            },
        )
    )

    # Ask for confirmation
    if skip_confirmation:
        print("\n--yes flag provided, proceeding with signing...\n")
        return True

    print("\n" + "-" * 60)
    print("⚠️  IMPORTANT: Signing documents with PHI may have compliance implications.")
    print("   Ensure you have proper authorization and the documents will be")
    print("   properly secured after signing.")
    print("-" * 60)

    while True:
        response = input("\nProceed with signing? [y/N]: ").strip().lower()
        if response in ("y", "yes"):
            logger.info("User confirmed to proceed despite PHI detection")
            return True
        elif response in ("n", "no", ""):
            logger.info("User aborted signing due to PHI detection")
            print("Signing cancelled by user.")
            return False
        else:
            print("Please enter 'y' or 'n'")


def _sign_real(args: argparse.Namespace, pdf_files: list[Path]) -> int:
    """Real signing with USB token."""
    # Check if PHI scanning is requested
    if getattr(args, "scan_phi", False):
        skip_confirmation = getattr(args, "yes", False)
        if not _scan_phi_for_files(pdf_files, skip_confirmation):
            return 130  # User cancelled

    logger.info("Connecting to USB token...")
    nss_handler = NSSHandler()
    nss_handler.initialize()

    tokens = nss_handler.get_available_tokens()
    if not tokens:
        logger.error("USB token not detected")
        return 1

    logger.info(f"Token found: {tokens[0]}")
    nss_handler.connect_token()

    pin = get_pin_from_user()
    nss_handler.authenticate(pin)
    logger.info("Authentication successful")

    cert_selector = CertificateSelector(nss_handler)
    certs = cert_selector.get_valid_certificates()

    if len(certs) > 1 and not args.cert:
        print("\nAvailable certificates:")
        for i, cert in enumerate(certs, 1):
            status = "⚠" if cert.is_expiring_soon else "✓"
            print(f"  {i}. [{status}] {cert.display_name} ({cert.days_until_expiry} days)")
        print(f"\nUsing default certificate: {certs[0].display_name}")
        print("Use --cert N to select another\n")

    cert_index = (args.cert - 1) if args.cert else 0
    if cert_index >= len(certs):
        logger.error(f"Certificate {args.cert} does not exist")
        nss_handler.close()
        return 1

    cert = certs[cert_index]
    logger.info(f"Using certificate: {cert.display_name}")

    try:
        lta_handler = create_lta_handler_from_settings()
    except Exception as e:
        logger.warning(f"TSA not available: {e}")
        lta_handler = None

    appearance = _resolve_cli_appearance(args)
    if getattr(args, "qr_code", None) and not getattr(args, "visible", None):
        logger.info("QR code requires visible signature, enabling --visible")

    # Get metadata fields from CLI args
    reason = getattr(args, "reason", None)
    location = getattr(args, "location", None)
    contact_info = getattr(args, "contact", None)

    batch_manager = BatchManager(nss_handler, lta_handler)

    def progress_callback(progress):
        pct = progress.percentage
        current = progress.current_file or "Completed"
        print(f"\r[{pct:5.1f}%] {current:<50}", end="", flush=True)

    overwrite = True if getattr(args, "overwrite", False) else None
    field_name = getattr(args, "field", None)
    passwords, password_failures = collect_pdf_passwords(
        pdf_files,
        create_new_field=field_name is None,
    )
    signable_files = [
        path for path in pdf_files if _canonical_pdf_path(path) not in password_failures
    ]

    print()
    result = batch_manager.sign_batch(
        pdf_files=signable_files,
        appearance=appearance,
        cert_id=cert.info.pkcs11_id,
        progress_callback=progress_callback,
        reason=reason,
        location=location,
        contact_info=contact_info,
        field_name=field_name,
        passwords=passwords,
        overwrite=overwrite,
    )
    _merge_password_failures(result, password_failures)
    print()

    nss_handler.close()

    _print_result_verification(result)
    _print_result_warnings(result)
    if result.all_successful:
        print(f"\n✓ {result.successful} file(s) signed successfully")
        return 0
    else:
        print(f"\n{result.successful} successful, {result.failed} failed")
        for path, error in result.get_failed_files():
            print(f"  ✗ {path.name}: {error}")
        return 1


def _structured_skip_reason(item) -> str | None:
    """Return the structured verification-skip code for a result item."""
    raw_reason = getattr(item, "verification_skipped_reason", None)
    if isinstance(raw_reason, str) and raw_reason.strip():
        return raw_reason.strip()
    verification = getattr(item, "verification", None)
    if verification is not None and not bool(getattr(verification, "checked", False)):
        error = str(getattr(verification, "error", None) or "").strip()
        if error in VERIFICATION_SKIP_REASONS:
            return error
    return None


def _verification_reasons(verification) -> list[str]:
    raw_reasons = getattr(verification, "reasons", None)
    if not isinstance(raw_reasons, (list, tuple)):
        return []
    return [str(reason).strip() for reason in raw_reasons if str(reason).strip()]


def _verification_human_detail(verification) -> str:
    reasons = _verification_reasons(verification)
    if reasons:
        return reasons[0]
    return str(getattr(verification, "error", None) or "").strip()


def _verification_warning_texts(item) -> set[str]:
    """Build warning strings already represented by the verification status line."""
    texts: set[str] = set()
    skip_reason = _structured_skip_reason(item)
    if skip_reason is not None:
        texts.add(format_verification_skip_reason(skip_reason))
    verification = getattr(item, "verification", None)
    if verification is None:
        return texts
    reasons = _verification_reasons(verification)
    error_text = str(getattr(verification, "error", None) or "").strip()
    checked = bool(getattr(verification, "checked", False))
    valid = bool(getattr(verification, "valid", False))
    trusted = bool(getattr(verification, "trusted", False))
    if not checked:
        detail = error_text or (reasons[0] if reasons else "") or translate("unknown reason")
        texts.add(translate("Post-sign verification could not be completed: {}").format(detail))
        texts.add(translate("Post-sign verification failed: {}").format(detail))
    elif not valid:
        detail = error_text or (reasons[0] if reasons else "") or translate("invalid signature")
        texts.add(translate("Post-sign verification failed: {}").format(detail))
    elif not trusted:
        texts.add(translate("Signature intact, certificate untrusted"))
    return texts


def _print_result_verification(result) -> None:
    """Print concise per-file post-sign verification status."""
    if result is None:
        return
    for item in getattr(result, "results", None) or []:
        if not getattr(item, "success", False):
            continue
        raw_path = getattr(item, "output_path", None) or getattr(item, "input_path", None)
        name = Path(raw_path).name if raw_path else "PDF"
        verification = getattr(item, "verification", None)
        skip_reason = _structured_skip_reason(item)
        if verification is None:
            if skip_reason is not None:
                print(f"  ⚠ {name}: {format_verification_skip_reason(skip_reason)}")
            continue
        checked = bool(getattr(verification, "checked", False))
        human_detail = _verification_human_detail(verification)
        if not checked:
            message = format_verification_skip_reason(skip_reason, human_detail)
            print(f"  ⚠ {name}: {message}")
            continue
        level = getattr(getattr(verification, "pades_level", None), "value", None)
        if not isinstance(level, str) or not level:
            level = getattr(item, "pades_level", None)
            level = getattr(level, "value", level) if level is not None else None
        level_text = f" · PAdES {level}" if isinstance(level, str) and level else ""
        valid = bool(getattr(verification, "valid", False))
        trusted = bool(getattr(verification, "trusted", False))
        if valid and trusted:
            print(f"  ✓ {name}: verified{level_text}")
        elif valid:
            print(f"  ⚠ {name}: Signature intact, certificate untrusted{level_text}")
        else:
            reason_text = f": {human_detail}" if human_detail else ""
            print(f"  ✗ {name}: verification failed{reason_text}{level_text}")


def _print_result_warnings(result) -> None:
    """Print non-fatal per-file signing warnings without secrets."""
    if result is None:
        return
    seen: set[tuple[str, str]] = set()
    for item in getattr(result, "results", None) or []:
        raw_warnings = getattr(item, "warnings", None)
        if not isinstance(raw_warnings, (list, tuple)):
            continue
        raw_path = getattr(item, "input_path", None)
        name = Path(raw_path).name if raw_path else "PDF"
        suppressed = _verification_warning_texts(item)
        for raw_warning in raw_warnings:
            text = str(raw_warning).strip()
            if not text or text in suppressed:
                continue
            key = (name, text)
            if key in seen:
                continue
            seen.add(key)
            print(f"  ⚠ {name}: {text}")


def _canonical_pdf_path(path: Path | str) -> Path:
    candidate = Path(path)
    try:
        return candidate.resolve()
    except OSError:
        return candidate


def _merge_password_failures(result, failures: dict[Path, str]) -> None:
    """Append preflight password failures to a batch result (in place)."""
    if not failures or result is None:
        return
    from pdfsigner.core.mock.mock_batch import MockSigningResult
    from pdfsigner.core.signer.pdf_signer import SigningResult

    is_mock = hasattr(result, "errors")
    for path, error in failures.items():
        entry = (
            MockSigningResult(success=False, input_path=path, output_path=None, error=error)
            if is_mock
            else SigningResult(success=False, input_path=path, output_path=None, error=error)
        )
        result.results.append(entry)
        result.failed += 1
        if is_mock:
            result.errors[path] = error
            result.all_successful = False
        if hasattr(result, "total"):
            result.total += 1


def _parse_page(page: str) -> str | int:
    """Parse page argument."""
    if page in ("last", "first"):
        return page
    try:
        return int(page) - 1
    except ValueError:
        return "last"


def _resolve_cli_appearance(args: argparse.Namespace):
    """Resolve appearance from settings plus only explicit CLI overrides."""
    visible = getattr(args, "visible", None)
    qr_enabled = getattr(args, "qr_code", None)
    if qr_enabled:
        visible = True
    raw_page = getattr(args, "page", None)
    page = _parse_page(raw_page) if raw_page is not None else None
    return appearance_from_settings(
        get_settings(),
        visible=visible,
        page=page,
        qr_enabled=qr_enabled,
    )
