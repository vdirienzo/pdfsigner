"""Consistency checks for documentation, help content and CLI/API options."""

from __future__ import annotations

import contextlib
import inspect
import io
import re
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi import params as fastapi_params

from pdfsigner import i18n
from pdfsigner.main import main

ROOT = Path(__file__).resolve().parents[2]
README = ROOT / "README.md"
CLAUDE = ROOT / "CLAUDE.md"
SECURITY_DOCS = ROOT / "docs" / "security" / "README.md"


def _readme() -> str:
    return README.read_text(encoding="utf-8")


def _help_plain() -> str:
    from pdfsigner.gui.dialogs import help_dialog

    previous = i18n._current_translation
    try:
        i18n.set_language("en")
        html = help_dialog.help_html()
    finally:
        i18n._current_translation = previous
    text = re.sub(r"<style>.*?</style>", " ", html, flags=re.DOTALL)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text)


def _cli_help_options(argv: list[str]) -> set[str]:
    out = io.StringIO()
    with patch.object(sys, "argv", argv):
        with contextlib.redirect_stdout(out), pytest.raises(SystemExit) as exc_info:
            main()
    assert exc_info.value.code == 0
    return set(re.findall(r"--[a-z0-9][a-z0-9-]*", out.getvalue()))


def test_cli_help_options_are_documented_in_readme() -> None:
    readme = _readme()
    for command in ("sign", "validate", "verify-qr"):
        options = _cli_help_options(["pdfsigner", command, "--help"])
        assert options, f"no options parsed for {command}"
        for option in sorted(options):
            assert option in readme, f"README does not document {command} option {option}"


def test_api_signing_form_fields_are_documented_in_readme() -> None:
    from pdfsigner.api.routes.sign import sign_document

    fields = sorted(
        name
        for name, parameter in inspect.signature(sign_document).parameters.items()
        if isinstance(parameter.default, (fastapi_params.Form, fastapi_params.File))
    )
    assert {"file", "pdf_password", "field_name", "signature_template", "qr_code"} <= set(fields)
    readme = _readme()
    for field in fields:
        assert field in readme, f"README does not document API form field {field}"


def test_api_validation_password_field_is_documented_in_readme() -> None:
    from pdfsigner.api.routes.validate import validate_document

    fields = {
        name
        for name, parameter in inspect.signature(validate_document).parameters.items()
        if isinstance(parameter.default, (fastapi_params.Form, fastapi_params.File))
    }
    assert {"file", "password"} <= fields
    assert "password" in _readme()


def test_api_server_side_signing_config_is_documented_in_readme() -> None:
    from pdfsigner.api.config import APISettings

    signing_fields = (
        "signing_backend",
        "pkcs12_path",
        "pkcs12_password",
        "pkcs11_pin",
        "pkcs11_pin_file",
        "pkcs11_token_label",
        "pkcs11_cert_label",
        "pkcs11_cert_id_hex",
        "signing_max_concurrency",
        "allow_request_pin",
    )
    for field in signing_fields:
        assert field in APISettings.model_fields
        assert f"PDFSIGNER_API_{field.upper()}" in _readme()


def test_readme_documents_current_features_and_avoids_stale_claims() -> None:
    readme = _readme()
    for expected in (
        "Trust Issuer",
        "native OS trust roots",
        "PKCS#12",
        "verify-qr",
        "pdfsigner://verify/1",
        "password-stdin",
        "encrypted PDFs",
        "Auto-verification",
        "visual-only",
        "appearance",
        "signing_not_configured",
        "auto_verify_after_signing",
        "Verification receipts",
        "/api/v1/sign/{id}/receipt",
    ):
        assert expected.lower() in readme.lower(), f"README missing {expected!r}"
    for stale in (
        "signed and notarized with an Apple Developer ID",
        "already signed and notarized by Apple",
        "POST /api/v1/encrypt/",
        "POST /api/v1/decrypt/",
        "http://localhost:8000/docs",
        "3,500+",
        "800+ tests",
        "Contact the document creator",
        "Local time (no TSA)",
        "SafeNet 5110",
    ):
        assert stale not in readme, f"README contains stale claim {stale!r}"


def test_readme_documents_core_settings_keys() -> None:
    readme = _readme()
    for key in (
        "default_visible",
        "default_page",
        "signature_template",
        "signature_width_mm",
        "signature_height_mm",
        "qr_enabled",
        "qr_position",
        "output_suffix",
        "output_overwrite",
        "ltv_enabled",
        "ltv_fail_open",
        "archive_ts_enabled",
        "archive_ts_auto",
        "auto_verify_after_signing",
        "validation_use_system_trust_store",
        "validation_allow_network",
        "validation_revocation_mode",
        "validation_network_timeout",
        "validation_custom_ca_dir",
        "healthcare_mode",
        "healthcare_session_timeout_minutes",
        "healthcare_max_sessions",
        "encryption_hipaa_mode",
        "encryption_default_strength",
        "eidas_enabled",
        "eidas_enforce_qualified",
        "eidas_validation_mode",
        "argentine_compliance_enabled",
    ):
        assert key in readme, f"README missing settings key {key}"


def test_claude_md_describes_pyside6_stack_without_legacy_toolkit() -> None:
    claude = CLAUDE.read_text(encoding="utf-8")
    lower = claude.lower()
    for forbidden in (
        "gtk",
        "libadwaita",
        "adw.",
        "glib",
        "gui/handlers",
        "settings_pages",
        "recentmanager",
        "~2675",
        "~1750",
        "87%",
    ):
        assert forbidden not in lower, f"CLAUDE.md still contains legacy reference {forbidden!r}"
    for expected in (
        "PySide6",
        "README.md",
        "tests/",
        "uv run pytest",
        "src/pdfsigner",
        "__version__",
        "AGENTS.md",
    ):
        assert expected in claude, f"CLAUDE.md missing {expected!r}"


def test_help_covers_current_workflows_without_stale_claims() -> None:
    plain = _help_plain()
    for heading in (
        "What is PDFSigner?",
        "Requirements",
        "How to sign a document?",
        "Signature Options",
        "Encrypted PDFs",
        "QR verification",
        "Validate Signatures",
        "Output files",
        "Command line",
        "Troubleshooting",
        "Legal Notice",
        "About PDFSigner",
    ):
        assert heading in plain, f"Help missing section {heading!r}"
    for expected in (
        "PKCS#12",
        "PKCS#11/NSS",
        "NSS database",
        "_signed",
        "file_signed (2).pdf",
        "collision-safe",
        "atomic",
        "Encrypted PDFs",
        "password",
        "owner password",
        "/Sig",
        "Trust Issuer",
        "SHA-256",
        "native operating-system trust roots",
        "verify-qr",
        "Legacy JSON",
        "one cryptographic signature",
        "visual-only",
        "Custom (select in preview)",
        "Verification receipts",
        "--receipt",
        "receipt=true",
        "/api/v1/sign/{id}/receipt",
        "Built with Python, PySide6 and pyHanko.",
    ):
        assert expected in plain, f"Help missing {expected!r}"
    for stale in (
        "Local time",
        "Contact the document creator",
        "Adobe Reader",
        "editing restrictions",
        "SafeNet 5110",
        "GTK",
    ):
        assert stale not in plain, f"Help contains stale claim {stale!r}"


def test_security_docs_document_native_trust_and_trust_issuer() -> None:
    security = SECURITY_DOCS.read_text(encoding="utf-8")
    for expected in (
        "Trust Store and Certificate Validation",
        "Windows certificate stores",
        "macOS keychains",
        "p11-kit",
        "Trust Issuer",
        "SHA-256",
        "not the operating system keychain",
        "validation_allow_network",
        "signing_not_configured",
    ):
        assert expected in security, f"docs/security/README.md missing {expected!r}"
    assert "/home/user/projects" not in security
    assert "3,500+" not in security
