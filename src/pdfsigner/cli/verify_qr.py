"""CLI command to verify a PDF against an offline QR payload."""

from __future__ import annotations

import argparse
from pathlib import Path

from PIL import Image

from pdfsigner.cli.utils import prompt_validation_password, read_password_from_stdin
from pdfsigner.core.signer.qr_verify import verify_qr_payload
from pdfsigner.core.validator.validator_types import SignatureStatus
from pdfsigner.i18n import _


class QRImageDecodeError(Exception):
    """Raised when a QR image cannot be decoded."""


class QRImageDecodeUnavailableError(QRImageDecodeError):
    """Raised when the optional zxing-cpp dependency is not installed."""


def decode_qr_image(image_path: Path | str) -> str:
    """Decode the first QR code payload from an image using optional zxing-cpp.

    The ``zxing-cpp`` dependency is an optional extra (``pdfsigner[qr]``); when
    absent this raises :class:`QRImageDecodeUnavailable` so the CLI can fail
    gracefully without a hard dependency.
    """
    try:
        import zxingcpp
    except Exception as exc:  # ImportError or native library load failure
        raise QRImageDecodeUnavailableError(
            _(
                "QR image decoding is unavailable: install the optional 'qr' extra "
                "(zxing-cpp) to decode --qr-image."
            )
        ) from exc

    path = Path(image_path)
    try:
        with Image.open(path) as image:
            prepared = image.convert("L")
    except Exception as exc:
        raise QRImageDecodeError(_("Could not open QR image: {}").format(exc)) from exc

    try:
        if hasattr(zxingcpp, "read_barcodes"):
            results = list(zxingcpp.read_barcodes(prepared))
        else:  # pragma: no cover - older zxing-cpp bindings
            result = zxingcpp.read_barcode(prepared)
            results = [result] if result is not None else []
    except Exception as exc:
        raise QRImageDecodeError(_("Could not decode QR image: {}").format(exc)) from exc

    for result in results:
        text = getattr(result, "text", None)
        if isinstance(text, str) and text:
            return text
    raise QRImageDecodeError(_("No QR code was found in the image."))


def localized_status_label(status: SignatureStatus | None) -> str:
    """Return a localized label for a signature status."""
    if status == SignatureStatus.VALID:
        return _("valid and trusted")
    if status == SignatureStatus.INTACT_UNTRUSTED:
        return _("intact but not trusted")
    if status == SignatureStatus.REVOKED:
        return _("revoked")
    if status == SignatureStatus.EXPIRED:
        return _("expired or not yet valid")
    if status == SignatureStatus.INVALID:
        return _("invalid")
    if status == SignatureStatus.INDETERMINATE:
        return _("indeterminate")
    return _("unknown")


def localized_revocation_label(value: str | None) -> str:
    """Return a localized label for a revocation status code."""
    if value == "revoked":
        return _("revoked")
    if value == "valid":
        return _("valid")
    if value == "unknown":
        return _("unknown")
    if value == "error":
        return _("error")
    return value or _("unknown")


def _print_report(report, pdf_path: Path) -> None:
    if report.legacy:
        print(_("✗ {}: legacy QR payload is unverifiable").format(pdf_path.name))
        for reason in report.reasons:
            print(f"  - {reason}")
        return
    if not report.payload_valid:
        print(_("✗ {}: invalid QR payload").format(pdf_path.name))
        for reason in report.reasons:
            print(f"  - {reason}")
        return

    print(_("File: {}").format(pdf_path.name))
    print(_("QR field: {}").format(report.field_name or ""))
    print(_("QR payload scope: {}").format(report.scope or ""))
    yes = _("yes")
    no = _("no")
    print(_("QR matches signature: {}").format(yes if report.qr_matches_signature else no))
    print(_("Signature valid: {}").format(yes if report.signature_valid else no))
    print(_("Signature trusted: {}").format(yes if report.signature_trusted else no))
    if report.status is not None:
        print(_("Signature status: {}").format(localized_status_label(report.status)))
    if report.revocation_status or report.revocation_message:
        detail = report.revocation_status or (
            "revoked" if report.status is not None and report.status.value == "revoked" else None
        )
        print(_("Revocation: {}").format(localized_revocation_label(detail)))
    if report.trust_problem:
        print(_("Trust problem: {}").format(report.trust_problem))
    if report.verified:
        print(_("✓ PDF matches the QR payload and its signature is valid"))
    else:
        print(_("✗ PDF verification failed"))
    for reason in report.reasons:
        print(f"  - {reason}")
    print(
        _(
            "Note: A QR payload only locates a signature; verification relies on "
            "the embedded signature."
        )
    )


def cmd_verify_qr(args: argparse.Namespace) -> int:
    """Verify a PDF against a QR payload provided as text or image."""
    pdf_path = Path(args.pdf)
    payload_text: str | None = getattr(args, "payload", None)
    qr_image = getattr(args, "qr_image", None)
    if payload_text and qr_image:
        print(_("Provide either --payload or --qr-image, not both"))
        return 1
    if qr_image:
        try:
            payload_text = decode_qr_image(qr_image)
        except QRImageDecodeError as exc:
            print(_("✗ {}").format(exc))
            return 1
    if not payload_text:
        print(_("Provide a QR payload with --payload or --qr-image"))
        return 1

    password_stdin = bool(getattr(args, "password_stdin", False))
    password = read_password_from_stdin() if password_stdin else None

    report = None
    while True:
        report = verify_qr_payload(pdf_path, payload_text, password=password)
        if report.error_code in ("password_required", "password_incorrect") and not password_stdin:
            entered = prompt_validation_password(
                pdf_path,
                error_code=report.error_code,
            )
            if entered is None:
                break
            password = entered
            continue
        break
    password = None

    if report is None:  # pragma: no cover - defensive
        return 1
    _print_report(report, pdf_path)
    return 0 if report.verified else 1


QRImageDecodeUnavailable = QRImageDecodeUnavailableError

__all__ = [
    "QRImageDecodeError",
    "QRImageDecodeUnavailable",
    "QRImageDecodeUnavailableError",
    "cmd_verify_qr",
    "decode_qr_image",
    "localized_revocation_label",
    "localized_status_label",
]
