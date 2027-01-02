"""Subprocess E2E tests for CLI validation of password-protected PDFs."""

# ruff: noqa: S603, S607, S105, S107

from __future__ import annotations

import subprocess

import fitz


def _create_locked_pdf(path, *, user_password: str = "pdf-secret") -> None:
    doc = fitz.open()
    try:
        page = doc.new_page(width=300, height=400)
        page.insert_text((72, 72), "Encrypted CLI validation")
        doc.save(
            str(path),
            encryption=fitz.PDF_ENCRYPT_AES_256,
            owner_pw="owner-secret",
            user_pw=user_password,
        )
    finally:
        doc.close()


def test_validate_help_shows_password_stdin_only():
    result = subprocess.run(
        ["uv", "run", "pdfsigner", "validate", "--help"],
        capture_output=True,
        text=True,
        timeout=30,
    )

    assert result.returncode == 0
    assert "--password-stdin" in result.stdout
    assert "--password " not in result.stdout
    assert "--password=" not in result.stdout


def test_validate_encrypted_requires_password_non_tty(tmp_path):
    pdf_path = tmp_path / "locked.pdf"
    _create_locked_pdf(pdf_path)

    result = subprocess.run(
        ["uv", "run", "pdfsigner", "validate", str(pdf_path)],
        input="",
        capture_output=True,
        text=True,
        timeout=60,
    )

    assert result.returncode != 0
    output = (result.stdout + result.stderr).lower()
    assert "password" in output
    assert "pdf-secret" not in output


def test_validate_encrypted_password_stdin_succeeds(tmp_path):
    pdf_path = tmp_path / "locked.pdf"
    _create_locked_pdf(pdf_path)

    result = subprocess.run(
        ["uv", "run", "pdfsigner", "validate", str(pdf_path), "--password-stdin"],
        input="pdf-secret\n",
        capture_output=True,
        text=True,
        timeout=60,
    )

    output = result.stdout + result.stderr
    assert result.returncode == 0, output
    assert "no signatures" in output.lower()
    assert "pdf-secret" not in output


def test_validate_encrypted_password_stdin_wrong_reports_error(tmp_path):
    pdf_path = tmp_path / "locked.pdf"
    _create_locked_pdf(pdf_path)

    result = subprocess.run(
        ["uv", "run", "pdfsigner", "validate", str(pdf_path), "--password-stdin"],
        input="wrong-cli-secret\n",
        capture_output=True,
        text=True,
        timeout=60,
    )

    output = result.stdout + result.stderr
    assert result.returncode != 0
    assert "incorrect" in output.lower()
    assert "wrong-cli-secret" not in output
