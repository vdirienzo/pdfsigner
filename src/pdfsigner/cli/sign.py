"""
sign.py - CLI signature command

Author: Homero Thompson del Lago del Terror

Implements the 'sign' command for PDF signing.
Supports real mode and dry-run.
"""

import argparse
import json
import os
from dataclasses import replace
from pathlib import Path
from typing import Any

from loguru import logger

from pdfsigner.cli.utils import (
    collect_pdf_files,
    collect_pdf_passwords,
    get_pin_from_user,
    resolve_pkcs12_password,
)
from pdfsigner.config.settings import get_settings
from pdfsigner.core.audit import AuditEventType, get_audit_logger
from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.phi import get_phi_scanner
from pdfsigner.core.reports.verification_receipt import build_verification_receipt
from pdfsigner.core.signer.appearance_defaults import (
    appearance_from_settings,
    validate_template_name,
)
from pdfsigner.core.signer.batch_manager import BatchManager
from pdfsigner.core.signer.lta_handler import (
    create_lta_handler_from_settings,
    validate_tsa_url,
)
from pdfsigner.core.signer.output_paths import prepare_output_dir
from pdfsigner.core.signer.signing_plan import (
    SigningDefaults,
    SigningPlan,
    SigningPlanOverride,
    build_signing_plan,
)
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


def _is_auto_field(args: argparse.Namespace) -> bool:
    return getattr(args, "field", None) == "auto"


def _skip_blocked_error(args: argparse.Namespace) -> str | None:
    if getattr(args, "skip_blocked", False) and not _is_auto_field(args):
        return translate("--skip-blocked can only be used with --field auto.")
    return None


def _build_cli_signing_plan(
    args: argparse.Namespace,
    pdf_files: list[Path],
    passwords: dict[Path, str],
) -> SigningPlan:
    """Build a per-file signing plan from explicit CLI options and settings."""
    appearance = _resolve_cli_appearance(args)
    settings = get_settings()
    suffix = getattr(settings, "output_suffix", "_signed")
    if not isinstance(suffix, str) or not suffix:
        suffix = "_signed"
    raw_output_dir = getattr(args, "output_dir", None)
    output_dir = Path(raw_output_dir) if raw_output_dir is not None else None
    overwrite = bool(getattr(settings, "output_overwrite", False))
    if getattr(args, "overwrite", False):
        overwrite = True
    defaults = SigningDefaults(
        appearance=appearance,
        reason=getattr(args, "reason", None) or None,
        location=getattr(args, "location", None) or None,
        contact_info=getattr(args, "contact", None) or None,
        template_override=appearance.template,
        embed_ltv=_resolve_embed_ltv(args),
        output_dir=output_dir,
        output_suffix=suffix,
        overwrite=overwrite,
    )
    return build_signing_plan([Path(path) for path in pdf_files], passwords, defaults)


def _plan_problem_entries(plan: SigningPlan) -> list:
    return [entry for entry in plan.entries if entry.status in ("blocked", "needs_choice")]


def _plan_entry_reason(entry) -> str:
    reason = "; ".join(entry.blockers)
    if reason:
        return reason
    if entry.status == "needs_choice":
        return translate("Multiple usable signature fields require a choice")
    if entry.status == "skipped":
        return translate("Skipped")
    return translate("Blocked")


def _print_plan_summary(plan: SigningPlan) -> None:
    print(translate("Signing plan:"))
    for entry in plan.entries:
        name = entry.input_path.name
        reason = _plan_entry_reason(entry)
        if entry.status == "ready":
            if entry.target == "field":
                target = translate("field '{name}'").format(name=entry.field_name or "?")
            else:
                target = translate("new signature field")
            if entry.placement is not None:
                placement = translate("page {page}").format(page=entry.placement.page_index + 1)
            else:
                placement = translate("invisible")
            print(f"  ✓ {name}: {target} · {placement}")
        elif entry.status == "needs_choice":
            print(f"  ✗ {name}: {translate('needs choice')}: {reason}")
        elif entry.status == "blocked":
            print(f"  ✗ {name}: {translate('blocked')}: {reason}")
        else:
            print(f"  - {name}: {translate('skipped')}: {reason}")


def _apply_skip_blocked(
    plan: SigningPlan,
    pdf_files: list[Path],
    passwords: dict[Path, str],
) -> SigningPlan:
    overrides: dict[Path, SigningPlanOverride] = {}
    for entry in plan.entries:
        if entry.status in ("blocked", "needs_choice"):
            overrides[entry.input_path] = SigningPlanOverride(target="skip", skip=True)
    if not overrides:
        return plan
    return build_signing_plan(
        [Path(path) for path in pdf_files],
        passwords,
        plan.defaults,
        overrides,
    )


def _prepare_auto_plan(
    args: argparse.Namespace,
    pdf_files: list[Path],
    passwords: dict[Path, str],
) -> SigningPlan | None:
    """Build/validate an auto plan; return None when signing must abort."""
    try:
        plan = _build_cli_signing_plan(args, pdf_files, passwords)
    except Exception as exc:
        logger.error(f"Could not build signing plan: {exc}")
        return None
    problems = _plan_problem_entries(plan)
    if problems and not getattr(args, "skip_blocked", False):
        _print_plan_summary(plan)
        print(
            translate("Signing aborted: resolve the blocked/ambiguous files or use --skip-blocked.")
        )
        return None
    if problems:
        plan = _apply_skip_blocked(plan, pdf_files, passwords)
    _print_plan_summary(plan)
    return plan


def _attach_plan_certificate(plan: SigningPlan, cert: Any) -> SigningPlan:
    pkcs11_id = getattr(getattr(cert, "info", None), "pkcs11_id", None)
    if not pkcs11_id:
        return plan
    return replace(
        plan,
        defaults=replace(plan.defaults, cert_id=bytes(pkcs11_id)),
    )


def _print_plan_skipped(result: Any) -> None:
    getter = getattr(result, "get_skipped_files", None)
    if not callable(getter):
        return
    for raw_path, reason in getter():
        print(f"  - {Path(raw_path).name}: {translate('skipped')}: {reason}")


def cmd_sign(args: argparse.Namespace) -> int:
    """Signature command."""
    try:
        pdf_files = collect_pdf_files(args.files, args.recursive)

        if not pdf_files:
            logger.error("No PDF files to sign")
            return 1

        logger.info(f"Files to sign: {len(pdf_files)}")

        if not _check_report_inputs(args, pdf_files):
            return 1

        _, tsa_error = _checked_tsa_url(args)
        if tsa_error:
            logger.error(f"Invalid TSA URL: {tsa_error}")
            return 1
        skip_blocked_error = _skip_blocked_error(args)
        if skip_blocked_error:
            logger.error(skip_blocked_error)
            print(skip_blocked_error)
            return 1

        raw_template = getattr(args, "template", None)
        if raw_template is not None:
            try:
                validate_template_name(raw_template)
            except ValueError as exc:
                logger.error(f"Invalid template: {exc}")
                return 1

        output_dir_error = _output_dir_error(args)
        if output_dir_error:
            logger.error(f"Invalid output directory: {output_dir_error}")
            return 1
        raw_output_dir = getattr(args, "output_dir", None)
        if raw_output_dir is not None:
            args.output_dir = prepare_output_dir(raw_output_dir)

        # Determine if we're in dry-run mode
        dry_run = _dry_run_mode or get_settings().dry_run

        p12_value = getattr(args, "p12", None)
        has_password_source = bool(
            getattr(args, "password_file", None) is not None
            or getattr(args, "password_stdin", False)
        )
        if p12_value is not None and dry_run:
            logger.error("PKCS#12 signing is unavailable in dry-run simulation mode")
            return 1
        if p12_value is None and has_password_source:
            logger.error("--password-file and --password-stdin require --p12")
            return 1
        if p12_value is not None and getattr(args, "cert", None) is not None:
            logger.error("--cert cannot be used with --p12")
            return 1
        if p12_value is not None and not Path(p12_value).is_file():
            logger.error(f"PKCS#12 file not found: {Path(p12_value).name}")
            return 1

        if dry_run:
            return _sign_dry_run(args, pdf_files)
        else:
            return _sign_real(args, pdf_files)

    except PDFSignerError as e:
        logger.error(f"Error: {e}")
        return 1
    except ValueError as e:
        logger.error(f"Error: {e}")
        return 1
    except KeyboardInterrupt:
        print("\nCancelled")
        return 130


def _sign_dry_run(args: argparse.Namespace, pdf_files: list[Path]) -> int:
    """Sign in simulation mode (dry-run)."""
    if getattr(args, "p12", None) is not None:
        logger.error("PKCS#12 signing is unavailable in dry-run simulation mode")
        return 1
    if getattr(args, "password_file", None) is not None or getattr(args, "password_stdin", False):
        logger.error("--password-file and --password-stdin require --p12")
        return 1
    if not _check_report_inputs(args, pdf_files):
        return 1
    _, tsa_error = _checked_tsa_url(args)
    if tsa_error:
        logger.error(f"Invalid TSA URL: {tsa_error}")
        return 1
    output_dir_error = _output_dir_error(args)
    if output_dir_error:
        logger.error(f"Invalid output directory: {output_dir_error}")
        return 1
    skip_blocked_error = _skip_blocked_error(args)
    if skip_blocked_error:
        logger.error(skip_blocked_error)
        print(skip_blocked_error)
        return 1

    from pdfsigner.core.mock import MockBatchManager, MockNSSHandler, create_mock_certificate

    print("\n" + "=" * 60)
    print("⚠️  DRY-RUN MODE - SIMULATION WITHOUT REAL TOKEN")
    print("=" * 60)
    print("Files will be copied with _signed suffix")
    print("but will NOT contain real digital signature.\n")

    auto_plan: SigningPlan | None = None
    if _is_auto_field(args):
        # Dry-run never prompts for passwords and never decrypts inputs.
        auto_plan = _prepare_auto_plan(args, pdf_files, {})
        if auto_plan is None:
            return 1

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
    if auto_plan is not None:
        result = batch_manager.sign_plan(
            auto_plan,
            {},
            progress_callback,
            overwrite=overwrite,
        )
    else:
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
            output_dir=getattr(args, "output_dir", None),
            embed_ltv=_resolve_embed_ltv(args),
        )
    print()

    nss_handler.close()

    print("\n" + "-" * 60)
    _mark_dry_run_receipts(args, result)
    _print_result_verification(result)
    _print_result_warnings(result)
    _print_result_receipts(result)
    if auto_plan is not None:
        _print_plan_skipped(result)
        exit_code = 0 if result.failed == 0 else 1
    else:
        exit_code = 0 if result.all_successful else 1
    if not _write_report_if_requested(
        args,
        result,
        dry_run=True,
        input_files=pdf_files,
        plan=auto_plan,
    ):
        exit_code = 1
    if auto_plan is not None:
        if result.failed == 0:
            print(f"✓ [DRY-RUN] {result.successful} file(s) copied with _signed suffix")
            skipped = int(getattr(result, "skipped", 0) or 0)
            if skipped:
                print(translate("{} file(s) skipped").format(skipped))
            print("\n⚠️  Note: Files are NOT actually signed.")
            print("   Copies were created to simulate the process.")
        else:
            print(
                f"[DRY-RUN] {result.successful} copied, {result.failed} failed, "
                f"{int(getattr(result, 'skipped', 0) or 0)} skipped"
            )
            for path, error in result.get_failed_files():
                print(f"  ✗ {path.name}: {error}")
    elif result.all_successful:
        print(f"✓ [DRY-RUN] {result.successful} file(s) copied with _signed suffix")
        print("\n⚠️  Note: Files are NOT actually signed.")
        print("   Copies were created to simulate the process.")
    else:
        print(f"[DRY-RUN] {result.successful} copied, {result.failed} failed")
        for path, error in result.get_failed_files():
            print(f"  ✗ {path.name}: {error}")
    return exit_code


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
    """Real signing with USB token or a PKCS#12 certificate file."""
    if getattr(args, "p12", None) is None and (
        getattr(args, "password_file", None) is not None or getattr(args, "password_stdin", False)
    ):
        logger.error("--password-file and --password-stdin require --p12")
        return 1
    if not _check_report_inputs(args, pdf_files):
        return 1
    tsa_override, tsa_error = _checked_tsa_url(args)
    if tsa_error:
        logger.error(f"Invalid TSA URL: {tsa_error}")
        return 1
    output_dir_error = _output_dir_error(args)
    if output_dir_error:
        logger.error(f"Invalid output directory: {output_dir_error}")
        return 1
    skip_blocked_error = _skip_blocked_error(args)
    if skip_blocked_error:
        logger.error(skip_blocked_error)
        print(skip_blocked_error)
        return 1

    # Check if PHI scanning is requested
    if getattr(args, "scan_phi", False):
        skip_confirmation = getattr(args, "yes", False)
        if not _scan_phi_for_files(pdf_files, skip_confirmation):
            return 130  # User cancelled

    try:
        appearance = _resolve_cli_appearance(args)
    except ValueError as exc:
        logger.error(f"Invalid signing options: {exc}")
        return 1

    auto_plan: SigningPlan | None = None
    auto_passwords: dict[Path, str] = {}
    try:
        if _is_auto_field(args):
            auto_passwords, _password_failures = collect_pdf_passwords(
                pdf_files,
                create_new_field=False,
            )
            auto_plan = _prepare_auto_plan(args, pdf_files, auto_passwords)
            if auto_plan is None:
                return 1

        if getattr(args, "p12", None) is not None:
            return _sign_real_pkcs12(
                args,
                pdf_files,
                appearance,
                tsa_override,
                auto_plan=auto_plan,
                auto_passwords=auto_passwords,
            )

        return _sign_real_token(
            args,
            pdf_files,
            appearance,
            tsa_override,
            auto_plan=auto_plan,
            auto_passwords=auto_passwords,
        )
    finally:
        auto_passwords.clear()


def _sign_real_token(
    args: argparse.Namespace,
    pdf_files: list[Path],
    appearance,
    tsa_override: str | None,
    *,
    auto_plan: SigningPlan | None = None,
    auto_passwords: dict[Path, str] | None = None,
) -> int:
    """Real signing with a USB token."""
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
        if tsa_override:
            try:
                lta_handler = create_lta_handler_from_settings(tsa_url_override=tsa_override)
            except Exception as e:
                logger.error(f"Invalid TSA URL: {e}")
                return 1
        else:
            try:
                lta_handler = create_lta_handler_from_settings()
            except Exception as e:
                logger.warning(f"TSA not available: {e}")
                lta_handler = None

        if getattr(args, "qr_code", None) and not getattr(args, "visible", None):
            logger.info("QR code requires visible signature, enabling --visible")

        batch_manager = BatchManager(nss_handler, lta_handler)
        result, plan = _execute_real_signing(
            args,
            pdf_files,
            appearance,
            batch_manager,
            cert=cert,
            auto_plan=auto_plan,
            auto_passwords=auto_passwords,
        )
    finally:
        nss_handler.close()
    return _finish_real_signing(args, result, pdf_files, plan=plan)


def _sign_real_pkcs12(
    args: argparse.Namespace,
    pdf_files: list[Path],
    appearance,
    tsa_override: str | None,
    *,
    auto_plan: SigningPlan | None = None,
    auto_passwords: dict[Path, str] | None = None,
) -> int:
    """Real signing with an unlocked PKCS#12 certificate (one unlock per batch)."""
    if getattr(args, "cert", None) is not None:
        logger.error("--cert cannot be used with --p12")
        return 1
    p12_path = Path(args.p12)
    password: str | None = None
    try:
        password = resolve_pkcs12_password(args, p12_path)
        signer = create_pkcs12_signer(p12_path, password)
    except PDFSignerError as exc:
        logger.error(f"Error: {exc}")
        return 1
    except (OSError, ValueError) as exc:
        logger.error(f"PKCS#12 password error: {exc}")
        return 1
    finally:
        password = None

    if tsa_override:
        try:
            lta_handler = create_lta_handler_from_settings(tsa_url_override=tsa_override)
        except Exception as e:
            logger.error(f"Invalid TSA URL: {e}")
            return 1
    else:
        try:
            lta_handler = create_lta_handler_from_settings()
        except Exception as e:
            logger.warning(f"TSA not available: {e}")
            lta_handler = None

    if getattr(args, "qr_code", None) and not getattr(args, "visible", None):
        logger.info("QR code requires visible signature, enabling --visible")

    batch_manager = BatchManager(signer=signer, lta_handler=lta_handler)
    result, plan = _execute_real_signing(
        args,
        pdf_files,
        appearance,
        batch_manager,
        auto_plan=auto_plan,
        auto_passwords=auto_passwords,
    )
    return _finish_real_signing(args, result, pdf_files, plan=plan)


def _execute_real_signing(
    args: argparse.Namespace,
    pdf_files: list[Path],
    appearance,
    batch_manager,
    *,
    cert: Any = None,
    auto_plan: SigningPlan | None = None,
    auto_passwords: dict[Path, str] | None = None,
):
    """Run planned or batch signing and return ``(result, executed_plan)``."""

    def progress_callback(progress):
        pct = progress.percentage
        current = progress.current_file or "Completed"
        print(f"\r[{pct:5.1f}%] {current:<50}", end="", flush=True)

    overwrite = True if getattr(args, "overwrite", False) else None
    field_name = getattr(args, "field", None)
    plan: SigningPlan | None = None
    if auto_plan is not None:
        plan = _attach_plan_certificate(auto_plan, cert) if cert is not None else auto_plan
        print()
        result = batch_manager.sign_plan(
            plan,
            dict(auto_passwords or {}),
            progress_callback,
            overwrite=overwrite,
        )
        _generate_receipts_for_result(
            args,
            result,
            auto_passwords or {},
            input_files=pdf_files,
        )
        print()
        return result, plan

    passwords, password_failures = collect_pdf_passwords(
        pdf_files,
        create_new_field=field_name is None,
    )
    try:
        signable_files = [
            path for path in pdf_files if _canonical_pdf_path(path) not in password_failures
        ]
        reason = getattr(args, "reason", None)
        location = getattr(args, "location", None)
        contact_info = getattr(args, "contact", None)
        print()
        result = batch_manager.sign_batch(
            pdf_files=signable_files,
            appearance=appearance,
            cert_id=None if cert is None else cert.info.pkcs11_id,
            template_override=appearance.template,
            progress_callback=progress_callback,
            reason=reason,
            location=location,
            contact_info=contact_info,
            field_name=field_name,
            passwords=dict(passwords),
            overwrite=overwrite,
            output_dir=getattr(args, "output_dir", None),
            embed_ltv=_resolve_embed_ltv(args),
        )
        _merge_password_failures(result, password_failures)
        _generate_receipts_for_result(
            args,
            result,
            passwords,
            input_files=pdf_files,
        )
        print()
        return result, None
    finally:
        passwords.clear()


def _finish_real_signing(
    args: argparse.Namespace,
    result,
    pdf_files: list[Path],
    *,
    plan: SigningPlan | None = None,
) -> int:
    """Print verification/results, write optional report and return exit code."""
    _print_result_verification(result)
    _print_result_warnings(result)
    _print_result_receipts(result)
    if plan is not None:
        _print_plan_skipped(result)
        exit_code = 0 if result.failed == 0 else 1
    else:
        exit_code = 0 if result.all_successful else 1
    if not _write_report_if_requested(
        args,
        result,
        dry_run=False,
        input_files=pdf_files,
        plan=plan,
    ):
        exit_code = 1
    if plan is not None:
        if result.failed == 0:
            print(f"\n✓ {result.successful} file(s) signed successfully")
            skipped = int(getattr(result, "skipped", 0) or 0)
            if skipped:
                print(translate("{} file(s) skipped").format(skipped))
        else:
            print(
                f"\n{result.successful} successful, {result.failed} failed, "
                f"{int(getattr(result, 'skipped', 0) or 0)} skipped"
            )
            for path, error in result.get_failed_files():
                print(f"  ✗ {path.name}: {error}")
    elif result.all_successful:
        print(f"\n✓ {result.successful} file(s) signed successfully")
    else:
        print(f"\n{result.successful} successful, {result.failed} failed")
        for path, error in result.get_failed_files():
            print(f"  ✗ {path.name}: {error}")
    return exit_code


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


def _add_receipt_warning(item: Any, message: str) -> None:
    """Append a non-fatal receipt warning to a signing result item."""
    text = str(message).strip()
    if not text:
        return
    warnings = getattr(item, "warnings", None)
    if isinstance(warnings, list):
        if text not in warnings:
            warnings.append(text)
        return
    try:
        setattr(item, "warnings", [text])
    except Exception:
        logger.warning(f"Could not record receipt warning: {text}")


def _generate_receipts_for_result(
    args: argparse.Namespace,
    result: Any,
    passwords: dict[Path, str] | None = None,
    *,
    input_files: list[Path] | None = None,
) -> None:
    """Generate sibling verification receipts for verified signing outputs.

    Receipt failures are non-fatal warnings: the signed output and the signing
    success status are preserved. Encrypted outputs use the in-memory PDF
    password collected for signing; passwords are never logged or written.
    """
    if result is None or not getattr(args, "receipt", False):
        return
    results = list(getattr(result, "results", None) or [])
    raw_report = getattr(args, "report", None)
    report_path = Path(raw_report) if raw_report is not None else None
    protected: list[Path] = [Path(path) for path in (input_files or [])]
    for item in results:
        for attribute in ("input_path", "output_path"):
            raw_path = getattr(item, attribute, None)
            if raw_path is not None:
                protected.append(Path(raw_path))

    for item in results:
        if getattr(item, "receipt_path", None) is None:
            try:
                item.receipt_path = None
            except Exception as exc:
                logger.debug(f"Could not initialize receipt path on result: {exc}")
        if not getattr(item, "success", False):
            continue
        raw_output = getattr(item, "output_path", None)
        if raw_output is None:
            continue
        output_path = Path(raw_output)
        verification = getattr(item, "verification", None)
        if (
            verification is None
            or not bool(getattr(verification, "checked", False))
            or not bool(getattr(verification, "valid", False))
        ):
            _add_receipt_warning(
                item,
                translate("Verification receipt skipped: signature was not verified"),
            )
            continue
        receipt_path = output_path.with_name(f"{output_path.stem}_receipt.pdf")
        if report_path is not None and _paths_collide(receipt_path, report_path):
            _add_receipt_warning(
                item,
                translate("Verification receipt not generated: path collides with the report path"),
            )
            continue
        if any(_paths_collide(receipt_path, candidate) for candidate in protected):
            _add_receipt_warning(
                item,
                translate("Verification receipt not generated: path collides with another PDF"),
            )
            continue
        password: str | None = None
        password_map = passwords or {}
        raw_input = getattr(item, "input_path", None)
        if raw_input is not None:
            password = password_map.get(_canonical_pdf_path(raw_input))
        if password is None:
            password = password_map.get(_canonical_pdf_path(output_path))
        raw_warnings = getattr(item, "warnings", None)
        warnings = (
            [str(warning) for warning in raw_warnings if str(warning).strip()]
            if isinstance(raw_warnings, (list, tuple))
            else []
        )
        try:
            build_verification_receipt(
                verification,
                output_path,
                receipt_path,
                password=password,
                warnings=warnings,
            )
        except Exception as exc:
            detail = str(exc).strip() or type(exc).__name__
            if password:
                detail = detail.replace(password, "[REDACTED]")
            _add_receipt_warning(
                item,
                translate("Verification receipt could not be generated: {}").format(detail),
            )
            logger.warning(f"Verification receipt could not be generated for {output_path.name}")
            continue
        finally:
            password = None
        try:
            item.receipt_path = receipt_path
        except Exception:
            logger.warning(f"Could not record receipt path for {output_path.name}")


def _mark_dry_run_receipts(args: argparse.Namespace, result: Any) -> None:
    """Report that --receipt is skipped in dry-run simulation mode."""
    if result is None or not getattr(args, "receipt", False):
        return
    for item in getattr(result, "results", None) or []:
        if getattr(item, "success", False):
            _add_receipt_warning(
                item,
                translate("Verification receipt skipped: dry-run mode"),
            )


def _print_result_receipts(result: Any) -> None:
    """Print sibling verification receipt paths for successful outputs."""
    if result is None:
        return
    for item in getattr(result, "results", None) or []:
        raw_receipt = getattr(item, "receipt_path", None)
        if raw_receipt is None:
            continue
        raw_input = getattr(item, "input_path", None) or getattr(item, "output_path", None)
        name = Path(raw_input).name if raw_input else "PDF"
        print(
            f"  \u2713 {name}: " + translate("Verification receipt saved: {}").format(raw_receipt)
        )


def _parse_page(page: str) -> str | int:
    """Parse page argument (last/first/all or 1-based numeric page)."""
    if not isinstance(page, str):
        return "last"
    normalized = page.strip().lower()
    if normalized in ("last", "first", "all"):
        return normalized
    try:
        number = int(normalized)
    except ValueError:
        return "last"
    if number < 1:
        return "last"
    return number - 1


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
        template=getattr(args, "template", None),
        position=getattr(args, "position", None),
    )


def _resolve_embed_ltv(args: argparse.Namespace) -> bool | None:
    """Return explicit LTV embedding override from --no-ltv (None = settings)."""
    explicit = getattr(args, "embed_ltv", None)
    if isinstance(explicit, bool):
        return explicit
    if getattr(args, "no_ltv", None):
        return False
    return None


def _json_level(value: Any) -> str | None:
    """Normalize enum-like PAdES/status values for JSON serialization."""
    if value is None:
        return None
    raw = getattr(value, "value", value)
    if isinstance(raw, str):
        return raw
    return str(raw)


def _json_verification(item: Any) -> dict[str, Any] | None:
    """Serialize a SignedOutputVerification without leaking secrets."""
    verification = getattr(item, "verification", None)
    if verification is None:
        return None
    raw_reasons = getattr(verification, "reasons", None)
    if isinstance(raw_reasons, (list, tuple)):
        reasons = [str(reason) for reason in raw_reasons if str(reason).strip()]
    elif raw_reasons:
        reasons = [str(raw_reasons)]
    else:
        reasons = []
    raw_error = getattr(verification, "error", None)
    return {
        "checked": bool(getattr(verification, "checked", False)),
        "signature_field": getattr(verification, "signature_field", None),
        "valid": bool(getattr(verification, "valid", False)),
        "trusted": bool(getattr(verification, "trusted", False)),
        "pades_level": _json_level(getattr(verification, "pades_level", None)),
        "status": _json_level(getattr(verification, "status", None)),
        "reasons": reasons,
        "error": str(raw_error) if raw_error is not None else None,
    }


def _serialize_signing_result(item: Any) -> dict[str, Any]:
    """Build one per-file report entry from a real or mock signing result."""
    raw_input = getattr(item, "input_path", None)
    raw_output = getattr(item, "output_path", None)
    input_path = str(raw_input) if raw_input is not None else None
    output_path = str(raw_output) if raw_output is not None else None
    raw_warnings = getattr(item, "warnings", None)
    warnings = (
        [str(warning).strip() for warning in raw_warnings if str(warning).strip()]
        if isinstance(raw_warnings, (list, tuple))
        else []
    )
    verification = _json_verification(item)
    pades_level = _json_level(getattr(item, "pades_level", None))
    if pades_level is None and verification is not None and verification.get("checked"):
        pades_level = verification.get("pades_level")
    raw_error = getattr(item, "error", None)
    raw_error_code = getattr(item, "error_code", None)
    raw_receipt = getattr(item, "receipt_path", None)
    receipt_path = str(raw_receipt) if raw_receipt is not None else None
    return {
        "input": input_path,
        "output": output_path,
        "receipt": receipt_path,
        "input_path": input_path,
        "output_path": output_path,
        "receipt_path": receipt_path,
        "success": bool(getattr(item, "success", False)),
        "error": str(raw_error) if raw_error is not None else None,
        "error_code": str(raw_error_code) if raw_error_code is not None else None,
        "warnings": warnings,
        "verification": verification,
        "verification_skipped_reason": _structured_skip_reason(item),
        "pades_level": pades_level,
        "field_name": getattr(item, "field_name", None),
    }


def _serialize_plan_entry(entry: Any) -> dict[str, Any]:
    """Serialize one signing plan entry with status and explicit reasons."""
    placement = getattr(entry, "placement", None)
    placement_data = None
    if placement is not None:
        placement_data = {
            "page_index": int(placement.page_index),
            "rect": [float(value) for value in placement.rect],
            "source": str(placement.source),
        }
    blockers = [str(reason) for reason in getattr(entry, "blockers", ()) or ()]
    warnings = [str(item) for item in getattr(entry, "warnings", ()) or ()]
    raw_output = getattr(entry, "output_hint", None)
    return {
        "input": str(entry.input_path),
        "input_path": str(entry.input_path),
        "target": str(entry.target),
        "field_name": getattr(entry, "field_name", None),
        "placement": placement_data,
        "status": str(entry.status),
        "blockers": blockers,
        "reasons": blockers,
        "warnings": warnings,
        "output_hint": str(raw_output) if raw_output is not None else None,
    }


def _build_report(result: Any, *, dry_run: bool, plan: Any = None) -> dict[str, Any]:
    """Build the JSON report payload for a signing batch."""
    raw_results = getattr(result, "results", None) or []
    plan_entries: list[dict[str, Any]] = []
    plan_map: dict[str, Any] = {}
    if plan is not None:
        for entry in getattr(plan, "entries", ()) or ():
            plan_entries.append(_serialize_plan_entry(entry))
            try:
                plan_map[str(_canonical_pdf_path(entry.input_path))] = entry
            except (TypeError, ValueError, OSError):
                continue
    files: list[dict[str, Any]] = []
    for item in raw_results:
        serialized = _serialize_signing_result(item)
        if plan is not None:
            raw_input = getattr(item, "input_path", None)
            entry = None
            if raw_input is not None:
                try:
                    entry = plan_map.get(str(_canonical_pdf_path(raw_input)))
                except (TypeError, ValueError, OSError):
                    entry = None
            if entry is not None:
                serialized["plan_status"] = str(entry.status)
                serialized["plan_reasons"] = [
                    str(reason) for reason in getattr(entry, "blockers", ()) or ()
                ]
                serialized["plan_field_name"] = getattr(entry, "field_name", None)
        files.append(serialized)
    total = getattr(result, "total", None)
    if not isinstance(total, int) or total == 0 and plan is not None:
        total = len(plan_entries) if plan is not None else len(files)
    successful = int(getattr(result, "successful", 0) or 0)
    failed = int(getattr(result, "failed", 0) or 0)
    skipped = int(getattr(result, "skipped", 0) or 0)
    all_successful = getattr(result, "all_successful", failed == 0)
    raw_skipped = getattr(result, "skipped_files", None)
    skipped_files: list[dict[str, str]] = []
    if isinstance(raw_skipped, (list, tuple)):
        for item in raw_skipped:
            if isinstance(item, (list, tuple)) and len(item) >= 2:
                skipped_files.append(
                    {
                        "input": str(item[0]),
                        "input_path": str(item[0]),
                        "reason": str(item[1]),
                    }
                )
    report: dict[str, Any] = {
        "command": "sign",
        "dry_run": bool(dry_run),
        "total": total,
        "successful": successful,
        "failed": failed,
        "skipped": skipped,
        "all_successful": bool(all_successful),
        "files": files,
        "results": files,
    }
    if skipped_files:
        report["skipped_files"] = skipped_files
    if plan is not None:
        report["plan"] = plan_entries
    return report


def _paths_collide(first: Path, second: Path) -> bool:
    """Return True when two paths refer to the same location."""
    first = Path(first)
    second = Path(second)
    try:
        if first.resolve(strict=False) == second.resolve(strict=False):
            return True
    except OSError:
        pass
    if os.path.abspath(os.fspath(first)) == os.path.abspath(os.fspath(second)):
        return True
    try:
        if first.exists() and second.exists() and os.path.samefile(first, second):
            return True
    except OSError:
        pass
    try:
        norm_first = os.path.normcase(os.path.abspath(os.fspath(first))).casefold()
        norm_second = os.path.normcase(os.path.abspath(os.fspath(second))).casefold()
        return norm_first == norm_second
    except (OSError, TypeError, ValueError):
        return False


def _checked_tsa_url(args: argparse.Namespace) -> tuple[str | None, str | None]:
    """Validate an optional CLI --tsa-url override early (before token/PIN)."""
    raw = getattr(args, "tsa_url", None)
    if not raw:
        return None, None
    try:
        return validate_tsa_url(str(raw)), None
    except ValueError as exc:
        return None, str(exc)


def _output_dir_error(args: argparse.Namespace) -> str | None:
    """Return an output-dir validation error message, or None when valid."""
    raw = getattr(args, "output_dir", None)
    if raw is None:
        return None
    try:
        prepare_output_dir(raw)
    except (OSError, ValueError) as exc:
        return str(exc)
    return None


def _check_report_inputs(args: argparse.Namespace, pdf_files: list[Path]) -> bool:
    """Reject a --report path that would overwrite one of the input PDFs."""
    raw_report = getattr(args, "report", None)
    if raw_report is None:
        return True
    report_path = Path(raw_report)
    for pdf in pdf_files:
        if _paths_collide(report_path, Path(pdf)):
            logger.error(
                f"Report path {report_path} collides with input file {pdf}; refusing to overwrite"
            )
            return False
    return True


def _report_collision(
    report_path: Path,
    result: Any,
    input_files: list[Path] | None,
) -> str | None:
    """Return a description of any input/output/receipt collision for report_path."""
    candidates: list[tuple[str, Path]] = [("input", Path(path)) for path in (input_files or [])]
    for item in getattr(result, "results", None) or []:
        raw_input = getattr(item, "input_path", None)
        raw_output = getattr(item, "output_path", None)
        raw_receipt = getattr(item, "receipt_path", None)
        if raw_input is not None:
            candidates.append(("input", Path(raw_input)))
        if raw_output is not None:
            candidates.append(("output", Path(raw_output)))
        if raw_receipt is not None:
            candidates.append(("receipt", Path(raw_receipt)))
    for label, candidate in candidates:
        if _paths_collide(report_path, candidate):
            return f"Report path {report_path} collides with {label} file {candidate}"
    return None


def _write_report_if_requested(
    args: argparse.Namespace,
    result: Any,
    *,
    dry_run: bool,
    input_files: list[Path] | None = None,
    plan: Any = None,
) -> bool:
    """Write the JSON results report when --report was provided."""
    report_path = getattr(args, "report", None)
    if report_path is None:
        return True
    path = Path(report_path)
    collision = _report_collision(path, result, input_files)
    if collision is not None:
        logger.error(f"{collision}; refusing to overwrite")
        return False
    try:
        if path.parent != Path("."):
            path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(
            json.dumps(
                _build_report(result, dry_run=dry_run, plan=plan),
                ensure_ascii=False,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )
    except (OSError, TypeError, ValueError) as exc:
        logger.error(f"Could not write signing report: {exc}")
        return False
    return True
