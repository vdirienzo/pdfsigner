"""Capture offscreen screenshots of the PDFSigner PySide6 UI for review/QA.

Usage:
    QT_QPA_PLATFORM=offscreen uv run python scripts/capture_gui_screens.py \
        --out /tmp/pdfsigner-screens

Screenshots are generated in light and dark themes without needing a display.
They are not pixel-diff regression tests; they make visual review repeatable.
"""

from __future__ import annotations

import argparse
import os
import tempfile
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
os.environ.setdefault("PDFSIGNER_DRY_RUN", "true")

import fitz
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from PySide6.QtWidgets import QApplication

from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.signer.signing_plan import (
    SigningDefaults,
    SigningPlanOverride,
    build_signing_plan,
)
from pdfsigner.core.validator.validator_types import (
    LTVInfo,
    PAdESLevel,
    SignatureInfo,
    SignatureStatus,
    ValidationResult,
)
from pdfsigner.gui.main_window import MainWindow
from pdfsigner.gui.models import (
    CertificateChoice,
    ProgressInfo,
    SignFileResult,
    SignOutcome,
)
from pdfsigner.gui.theme import apply_theme


def _pump(app: QApplication, seconds: float = 0.2) -> None:
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        app.processEvents()
        time.sleep(0.01)


def _wait_until(app: QApplication, predicate, timeout: float = 4.0) -> bool:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        app.processEvents()
        if predicate():
            return True
        time.sleep(0.02)
    return bool(predicate())


def _make_pdfs(folder: Path) -> list[Path]:
    names = [
        "rental_agreement_2026.pdf",
        "special_power_of_attorney.pdf",
        "board_meeting_minutes.pdf",
        "signed_audit_report.pdf",
        "mortgage_loan_application.pdf",
    ]
    paths: list[Path] = []
    for name in names:
        path = folder / name
        doc = fitz.open()
        page = doc.new_page(width=595, height=842)
        page.insert_text((72, 72), name, fontsize=18)
        doc.save(path)
        doc.close()
        paths.append(path)
    return paths


def _make_pdf_with_fields(path: Path, field_names: list[str]) -> Path:
    """Write a minimal PDF with AcroForm signature widgets for plan captures."""
    from pyhanko.pdf_utils import generic
    from pyhanko.pdf_utils.generic import ArrayObject, NumberObject, pdf_name, pdf_string
    from pyhanko.pdf_utils.writer import PdfFileWriter

    writer = PdfFileWriter()
    page = generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): ArrayObject([NumberObject(value) for value in (0, 0, 612, 792)]),
            pdf_name("/Resources"): generic.DictionaryObject(),
            pdf_name("/Annots"): ArrayObject(),
        }
    )
    page_ref = writer.insert_page(page)
    field_refs = ArrayObject()
    for index, name in enumerate(field_names):
        y = 72 + index * 90
        field = generic.DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Annot"),
                pdf_name("/Subtype"): pdf_name("/Widget"),
                pdf_name("/FT"): pdf_name("/Sig"),
                pdf_name("/T"): pdf_string(name),
                pdf_name("/Rect"): ArrayObject(
                    [NumberObject(value) for value in (72, y, 272, y + 50)]
                ),
                pdf_name("/P"): page_ref,
                pdf_name("/Ff"): NumberObject(0),
                pdf_name("/F"): NumberObject(4),
            }
        )
        field_ref = writer.add_object(field)
        page[pdf_name("/Annots")].append(field_ref)
        field_refs.append(field_ref)
    writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
        {
            pdf_name("/Fields"): field_refs,
            pdf_name("/SigFlags"): NumberObject(3),
        }
    )
    with path.open("wb") as output:
        writer.write(output)
    return path


def _demo_certs() -> list[CertificateChoice]:
    return [
        CertificateChoice(
            label="Alex Morgan",
            display_name="Alex Morgan",
            subject="CN=Alex Morgan,O=PDFSigner,C=AR",
            issuer="CN=Argentina Root CA,O=AFIP,C=AR",
            serial_number="3A7F91C2D4E8",
            not_before="2025-01-15T00:00:00+00:00",
            not_after="2027-01-15T00:00:00+00:00",
            pkcs11_id=b"demo-cert",
            days_until_expiry=365,
        ),
        CertificateChoice(
            label="Organization Seal",
            display_name="Organization Seal",
            subject="CN=Organization Seal,O=Estudio Jurídico,C=AR",
            issuer="CN=Argentina Root CA,O=AFNI,C=AR",
            serial_number="7B22C9D1AA10",
            not_before="2024-06-01T00:00:00+00:00",
            not_after="2026-02-10T00:00:00+00:00",
            pkcs11_id=b"org-cert",
            days_until_expiry=21,
            is_expiring_soon=True,
        ),
    ]


def _validation_result(pdf: Path) -> ValidationResult:
    now = datetime.now(UTC)
    signatures = [
        SignatureInfo(
            signer_name="Alex Morgan",
            signer_email="homero@example.com",
            signing_time=now - timedelta(hours=2),
            is_timestamp_valid=True,
            certificate_issuer="Argentina Root CA",
            certificate_serial="3A7F91C2D4E8",
            certificate_valid_from=now - timedelta(days=300),
            certificate_valid_to=now + timedelta(days=365),
            status=SignatureStatus.VALID,
            status_message="Signature is valid",
            field_name="Signature1",
            covers_whole_document=True,
            is_modification_allowed=False,
            page_number=1,
            trusted=True,
            integrity_ok=True,
            timestamp_trusted=True,
            trust_anchor="Argentina Root CA",
            revocation_status="valid",
            revocation_message="OCSP: good",
            ltv_info=LTVInfo(
                has_dss=True,
                has_ocsp_in_dss=True,
                has_crl_in_dss=False,
                has_archive_timestamp=True,
                pades_level=PAdESLevel.B_LTA,
            ),
            eidas_level="AdES-QC",
            eidas_tsp_name="Argentina Root CA",
        ),
        SignatureInfo(
            signer_name="Organization Seal",
            signer_email=None,
            signing_time=now - timedelta(days=3),
            is_timestamp_valid=False,
            certificate_issuer="Argentina Root CA",
            certificate_serial="7B22C9D1AA10",
            certificate_valid_from=now - timedelta(days=700),
            certificate_valid_to=now - timedelta(days=2),
            status=SignatureStatus.INVALID,
            status_message="The document was modified after signing",
            field_name="Signature2",
            covers_whole_document=False,
            is_modification_allowed=True,
            page_number=2,
            revocation_status="revoked",
            revocation_message="Certificate revoked",
            ltv_info=LTVInfo(pades_level=PAdESLevel.B_T),
        ),
    ]
    return ValidationResult(
        file_path=pdf,
        is_signed=True,
        signature_count=2,
        all_valid=False,
        signatures=signatures,
    )


def _demo_certificate_der() -> bytes:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Demo"),
            x509.NameAttribute(NameOID.COMMON_NAME, "Alex Morgan"),
        ]
    )
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC) - timedelta(days=30))
        .not_valid_after(datetime.now(UTC) + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=True,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _shot(app: QApplication, widget, out: Path, name: str, theme: str) -> None:
    apply_theme(app, theme)
    widget.show()
    _pump(app, 0.25)
    widget.grab().save(str(out / f"{name}_{theme}.png"))
    widget.close()
    widget.deleteLater()
    _pump(app, 0.05)


def capture(out: Path) -> int:
    out.mkdir(parents=True, exist_ok=True)
    work = out / "_work"
    work.mkdir(exist_ok=True)
    pdfs = _make_pdfs(work)
    app = QApplication([])

    # Main window: empty and populated states.
    for theme in ("light", "dark"):
        apply_theme(app, theme)
        empty = MainWindow()
        empty.show()
        _wait_until(app, lambda: not empty._cert_loading)
        empty.toast.hide()
        _pump(app, 0.2)
        empty.grab().save(str(out / f"01_main_empty_{theme}.png"))
        empty.close()
        empty.deleteLater()
        _pump(app, 0.05)

        apply_theme(app, theme)
        main = MainWindow()
        main.show()
        _wait_until(app, lambda: not main._cert_loading)
        main.cert_selector.set_certificates(_demo_certs())
        # Display-only paths keep README screenshots free of temporary folders.
        display_paths = [
            Path("/Users/you/Documents/Contracts/Software License Agreement.pdf"),
            Path("/Users/you/Documents/Legal/NDA - Acme Corp.pdf"),
            Path("/Users/you/Documents/Reports/Q4 Financial Report.pdf"),
        ]
        for display_path in display_paths:
            main.file_list.add_file(display_path)
        main._on_files_changed()
        main.file_list.update_file_status(display_paths[0], "signed", "2 signatures · PAdES B-LTA")
        main.file_list.update_file_status(display_paths[1], "processing", "Signing…")
        main.file_list.update_file_status(
            display_paths[2], "error", "Protected against modifications"
        )
        main.statusBar().showMessage("Ready")
        main._update_action_states()
        main.toast.hide()
        _pump(app, 0.25)
        main.grab().save(str(out / f"02_main_populated_{theme}.png"))
        main.close()
        main.deleteLater()
        _pump(app, 0.05)

    from pdfsigner.gui.dialogs.about_dialog import AboutDialog
    from pdfsigner.gui.dialogs.certificate_details_dialog import CertificateDetailsDialog
    from pdfsigner.gui.dialogs.export_report_dialog import ExportReportDialog
    from pdfsigner.gui.dialogs.help_dialog import HelpDialog
    from pdfsigner.gui.dialogs.nss_wizard import NSSSetupWizard
    from pdfsigner.gui.dialogs.pin_dialog import PinDialog
    from pdfsigner.gui.dialogs.progress_dialog import ProgressDialog
    from pdfsigner.gui.dialogs.settings_dialog import SettingsDialog
    from pdfsigner.gui.dialogs.shortcuts_dialog import ShortcutsDialog
    from pdfsigner.gui.dialogs.signature_options_dialog import SignatureOptionsDialog
    from pdfsigner.gui.dialogs.template_editor_dialog import TemplateEditorDialog
    from pdfsigner.gui.dialogs.trust_issuer_dialog import TrustIssuerDialog
    from pdfsigner.gui.dialogs.validation_dialog import ValidationDialog

    validation = _validation_result(pdfs[3])
    cert_der = _demo_certificate_der()

    plan_folder = work / "batch"
    plan_folder.mkdir(exist_ok=True)
    plan_field_pdf = _make_pdf_with_fields(
        plan_folder / "service_agreement_2026.pdf", ["Signature1"]
    )
    plan_plain_pdf = plan_folder / "nda_acme_corp.pdf"
    doc = fitz.open()
    page = doc.new_page(width=595, height=842)
    page.insert_text((72, 72), "Mutual NDA - Acme Corp", fontsize=18)
    doc.save(plan_plain_pdf)
    doc.close()
    plan_skipped_pdf = _make_pdf_with_fields(plan_folder / "expense_report_q4.pdf", ["Approver1"])
    plan = build_signing_plan(
        [plan_field_pdf, plan_plain_pdf, plan_skipped_pdf],
        {},
        SigningDefaults(
            appearance=SignatureAppearance(
                visible=True,
                page="last",
                position_preference=PositionPreference.BOTTOM_RIGHT,
            ),
            template_override="default",
            output_suffix="_signed",
            overwrite=False,
        ),
        {plan_skipped_pdf: SigningPlanOverride(target="skip")},
    )

    for theme in ("light", "dark"):
        _shot(app, PinDialog(dry_run=True), out, "03_pin_dryrun", theme)

        apply_theme(app, theme)
        options = SignatureOptionsDialog(
            preview_files=pdfs[:1],
            default_appearance=SignatureAppearance(
                visible=True,
                page="last",
                position_preference=PositionPreference.BOTTOM_RIGHT,
            ),
        )
        options.template_combo.setCurrentIndex(1)
        options.resize(840, 640)
        options.show()
        _pump(app, 0.25)
        options.grab().save(str(out / f"04_options_visible_{theme}.png"))
        options.close()
        options.deleteLater()
        _pump(app, 0.05)

        apply_theme(app, theme)
        progress = ProgressDialog(files=pdfs[:3])
        progress.set_progress(
            ProgressInfo(
                total=3,
                completed=1,
                failed=0,
                current_file=pdfs[1].name,
                current_path=pdfs[1],
                percentage=33.0,
                status="processing",
            )
        )
        progress.show()
        _pump(app, 0.2)
        progress.grab().save(str(out / f"05_progress_running_{theme}.png"))
        progress.finish(
            SignOutcome(
                total=3,
                successful=2,
                failed=1,
                results=[
                    SignFileResult(True, pdfs[0], pdfs[0].with_name("rental_agreement_signed.pdf")),
                    SignFileResult(True, pdfs[1], pdfs[1].with_name("special_power_signed.pdf")),
                    SignFileResult(False, pdfs[2], None, error="PDF protegido contra cambios"),
                ],
                dry_run=True,
            )
        )
        _pump(app, 0.2)
        progress.grab().save(str(out / f"06_progress_finished_{theme}.png"))
        progress.close()
        progress.deleteLater()
        _pump(app, 0.05)

        apply_theme(app, theme)
        validation_dialog = ValidationDialog(result=validation)
        validation_dialog.show()
        _pump(app, 0.2)
        validation_dialog.grab().save(str(out / f"07_validation_{theme}.png"))
        validation_dialog.close()
        validation_dialog.deleteLater()
        _pump(app, 0.05)

        apply_theme(app, theme)
        settings = SettingsDialog()
        settings.show()
        _pump(app, 0.25)
        for index, page_name in enumerate(
            ("general", "signature", "security", "healthcare", "compliance")
        ):
            settings.nav_list.setCurrentRow(index)
            _pump(app, 0.12)
            settings.grab().save(str(out / f"08_settings_{page_name}_{theme}.png"))
        settings.close()
        settings.deleteLater()
        _pump(app, 0.05)

        apply_theme(app, theme)
        editor = TemplateEditorDialog()
        editor.show()
        _pump(app, 0.35)
        editor.grab().save(str(out / f"09_template_editor_{theme}.png"))
        editor.close()
        editor.deleteLater()
        _pump(app, 0.05)

        _shot(app, AboutDialog(), out, "10_about", theme)
        _shot(app, HelpDialog(), out, "11_help", theme)
        _shot(app, ShortcutsDialog(), out, "12_shortcuts", theme)
        _shot(app, NSSSetupWizard(), out, "13_nss_wizard", theme)

        apply_theme(app, theme)
        cert_dialog = CertificateDetailsDialog(cert_bytes=cert_der)
        cert_dialog.show()
        _pump(app, 0.2)
        cert_dialog.grab().save(str(out / f"14_cert_details_{theme}.png"))
        cert_dialog.close()
        cert_dialog.deleteLater()
        _pump(app, 0.05)

        apply_theme(app, theme)
        export_dialog = ExportReportDialog(validation_result=validation)
        export_dialog.show()
        _pump(app, 0.2)
        export_dialog.grab().save(str(out / f"15_export_report_{theme}.png"))
        export_dialog.close()
        export_dialog.deleteLater()
        _pump(app, 0.05)

        apply_theme(app, theme)
        plan_dialog = SignatureOptionsDialog(plan=plan)
        plan_dialog.resize(920, 680)
        plan_dialog.show()
        _pump(app, 0.3)
        plan_dialog.grab().save(str(out / f"16_batch_plan_{theme}.png"))
        plan_dialog.close()
        plan_dialog.deleteLater()
        _pump(app, 0.05)

        apply_theme(app, theme)
        trust_dialog = TrustIssuerDialog(certificate=cert_der)
        trust_dialog.show()
        _pump(app, 0.25)
        trust_dialog.grab().save(str(out / f"17_trust_issuer_{theme}.png"))
        trust_dialog.close()
        trust_dialog.deleteLater()
        _pump(app, 0.05)

    return len(list(out.glob("*.png")))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--out",
        type=Path,
        default=Path(tempfile.gettempdir()) / "pdfsigner-screens",
    )
    args = parser.parse_args()
    count = capture(args.out)
    print(f"Captured {count} screenshots in {args.out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
