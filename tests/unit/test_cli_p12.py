"""Tests for CLI PKCS#12 signing, password sources and argv redaction."""

from __future__ import annotations

import io
import re
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import fitz
import pytest

from pdfsigner.cli.sign import _sign_dry_run, _sign_real
from tests.fixtures.test_certificates import create_basic_pkcs12

P12_PASSWORD = "cli-p12-secret"  # noqa: S105
WRONG_PASSWORD = "totally-wrong-secret"  # noqa: S105


def _make_pdf(path: Path, text: str = "CLI P12 PDF") -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=600)
        page.insert_text((72, 72), text)
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _settings(**overrides):
    values = {
        "output_suffix": "_signed",
        "output_overwrite": False,
        "ltv_enabled": False,
        "ltv_fail_open": True,
        "ltv_ocsp_timeout": 10,
        "ltv_crl_timeout": 30,
        "ltv_prefer_ocsp": True,
        "archive_ts_enabled": False,
        "archive_ts_auto": False,
        "tsa_url": "",
        "archive_ts_tsa_urls": [],
        "dry_run": False,
        "default_visible": False,
        "default_page": "last",
        "signature_width_mm": 50,
        "signature_height_mm": 20,
        "signature_image_path": None,
        "qr_enabled": False,
        "qr_position": "left",
        "signature_template": "",
        "signature_position": "auto",
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _args(
    p12: Path | str | None,
    *,
    password_file: Path | str | None = None,
    password_stdin: bool = False,
    extra: dict | None = None,
) -> SimpleNamespace:
    values = {
        "p12": p12,
        "password_file": password_file,
        "password_stdin": password_stdin,
        "cert": None,
        "page": None,
        "visible": False,
        "qr_code": None,
        "template": None,
        "position": None,
        "tsa_url": None,
        "output_dir": None,
        "report": None,
        "no_ltv": True,
        "reason": None,
        "location": None,
        "contact": None,
        "overwrite": False,
        "field": None,
        "scan_phi": False,
    }
    if extra:
        values.update(extra)
    return SimpleNamespace(**values)


@pytest.fixture
def p12_bundle(tmp_path: Path) -> tuple[Path, str]:
    return create_basic_pkcs12(tmp_path / "signer.p12", password=P12_PASSWORD)


def _patch_cli_environment(monkeypatch, settings=None):
    monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: settings or _settings())
    monkeypatch.setattr(
        "pdfsigner.cli.sign.create_lta_handler_from_settings",
        lambda *args, **kwargs: None,
    )


def _capture_errors(monkeypatch):
    from pdfsigner.cli import sign as sign_module

    errors: list[str] = []
    monkeypatch.setattr(sign_module.logger, "error", lambda message: errors.append(str(message)))
    return sign_module, errors


class TestCliP12PasswordSources:
    def test_help_lists_p12_options_and_no_bare_password(self, capsys):
        from pdfsigner.main import main

        with patch.object(sys, "argv", ["pdfsigner", "sign", "--help"]):
            with pytest.raises(SystemExit) as exc_info:
                main()
        assert exc_info.value.code == 0
        output = capsys.readouterr().out
        assert "--p12" in output
        assert "--password-file" in output
        assert "--password-stdin" in output
        assert not re.search(r"--password(?![\w-])", output)

    def test_multiple_password_sources_rejected_by_parser(self, tmp_path: Path):
        from pdfsigner.main import main

        p12 = tmp_path / "signer.p12"
        pw = tmp_path / "pw.txt"
        pw.write_text("secret\n", encoding="utf-8")
        with patch.object(
            sys,
            "argv",
            [
                "pdfsigner",
                "sign",
                str(tmp_path / "doc.pdf"),
                "--p12",
                str(p12),
                "--password-file",
                str(pw),
                "--password-stdin",
            ],
        ):
            with pytest.raises(SystemExit) as exc_info:
                main()
        assert exc_info.value.code == 2

    def test_bare_password_option_not_accepted_by_sign_parser(self, tmp_path: Path):
        from pdfsigner.main import main

        with patch.object(
            sys,
            "argv",
            [
                "pdfsigner",
                "sign",
                str(tmp_path / "doc.pdf"),
                "--p12",
                str(tmp_path / "signer.p12"),
                "--password",
                "argv-secret",
            ],
        ):
            with pytest.raises(SystemExit) as exc_info:
                main()
        assert exc_info.value.code == 2

    def test_runtime_conflicting_sources_return_error_without_secret(
        self, tmp_path: Path, monkeypatch
    ):
        p12, password = create_basic_pkcs12(tmp_path / "signer.p12", password=P12_PASSWORD)
        pw = tmp_path / "pw.txt"
        pw.write_text(password, encoding="utf-8")
        pdf = _make_pdf(tmp_path / "doc.pdf")
        sign_module, errors = _capture_errors(monkeypatch)
        _patch_cli_environment(monkeypatch)
        args = _args(p12, password_file=pw, password_stdin=True)
        assert _sign_real(args, [pdf]) == 1
        assert errors
        assert password not in " ".join(errors)
        assert not (tmp_path / "doc_signed.pdf").exists()

    def test_password_source_without_p12_rejected(self, tmp_path: Path, monkeypatch):
        pdf = _make_pdf(tmp_path / "doc.pdf")
        pw = tmp_path / "pw.txt"
        pw.write_text("secret", encoding="utf-8")
        _sign_module, errors = _capture_errors(monkeypatch)
        _patch_cli_environment(monkeypatch)
        assert _sign_real(_args(None, password_file=pw), [pdf]) == 1
        assert any("require --p12" in message for message in errors)


class TestCliP12RealSigning:
    def test_password_file_real_sign_once_per_batch_without_token(
        self, tmp_path: Path, p12_bundle, monkeypatch
    ):
        p12, password = p12_bundle
        first = _make_pdf(tmp_path / "first.pdf")
        second = _make_pdf(tmp_path / "second.pdf")
        pw_file = tmp_path / "p12-password.txt"
        pw_file.write_text(password + "\n", encoding="utf-8")
        _patch_cli_environment(monkeypatch)
        sign_module, _errors = _capture_errors(monkeypatch)

        def fail_nss(*args, **kwargs):
            raise AssertionError("PKCS#12 signing must not touch the NSS token")

        monkeypatch.setattr(sign_module, "NSSHandler", fail_nss)
        unlock_calls: list[tuple[Path, str]] = []
        original = sign_module.create_pkcs12_signer

        def recording_signer(path, entered_password):
            unlock_calls.append((Path(path), entered_password))
            return original(path, entered_password)

        monkeypatch.setattr(sign_module, "create_pkcs12_signer", recording_signer)

        args = _args(p12, password_file=pw_file)
        assert _sign_real(args, [first, second]) == 0
        assert len(unlock_calls) == 1
        assert unlock_calls[0][0] == p12
        assert unlock_calls[0][1] == password
        assert (tmp_path / "first_signed.pdf").is_file()
        assert (tmp_path / "second_signed.pdf").is_file()

    def test_password_stdin_real_sign(self, tmp_path: Path, p12_bundle, monkeypatch):
        p12, password = p12_bundle
        pdf = _make_pdf(tmp_path / "stdin.pdf")
        _patch_cli_environment(monkeypatch)
        monkeypatch.setattr(sys, "stdin", io.StringIO(password + "\n"))
        sign_module, _errors = _capture_errors(monkeypatch)
        seen: list[str] = []
        original = sign_module.create_pkcs12_signer

        def recording_signer(path, entered_password):
            seen.append(entered_password)
            return original(path, entered_password)

        monkeypatch.setattr(sign_module, "create_pkcs12_signer", recording_signer)
        assert _sign_real(_args(p12, password_stdin=True), [pdf]) == 0
        assert seen == [password]

    def test_tty_getpass_fallback(self, tmp_path: Path, p12_bundle, monkeypatch):
        p12, password = p12_bundle
        pdf = _make_pdf(tmp_path / "tty.pdf")
        _patch_cli_environment(monkeypatch)
        monkeypatch.setattr("pdfsigner.cli.utils.sys.stdin", SimpleNamespace(isatty=lambda: True))
        prompts: list[str] = []

        def fake_getpass(prompt):
            prompts.append(prompt)
            return password

        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fake_getpass)
        _sign_module, _errors = _capture_errors(monkeypatch)
        assert _sign_real(_args(p12), [pdf]) == 0
        assert len(prompts) == 1
        assert "PKCS#12" in prompts[0]
        assert password not in prompts[0]

    def test_non_tty_without_password_source_fails(self, tmp_path: Path, p12_bundle, monkeypatch):
        p12, password = p12_bundle
        pdf = _make_pdf(tmp_path / "non-tty.pdf")
        _patch_cli_environment(monkeypatch)
        monkeypatch.setattr("pdfsigner.cli.utils.sys.stdin", SimpleNamespace(isatty=lambda: False))
        _sign_module, errors = _capture_errors(monkeypatch)
        assert _sign_real(_args(p12), [pdf]) == 1
        assert errors
        assert password not in " ".join(errors)

    def test_wrong_password_returns_error_without_leaking_secret(
        self, tmp_path: Path, p12_bundle, monkeypatch
    ):
        p12, _password = p12_bundle
        pdf = _make_pdf(tmp_path / "wrong.pdf")
        pw_file = tmp_path / "pw.txt"
        pw_file.write_text(WRONG_PASSWORD, encoding="utf-8")
        _patch_cli_environment(monkeypatch)
        _sign_module, errors = _capture_errors(monkeypatch)
        assert _sign_real(_args(p12, password_file=pw_file), [pdf]) == 1
        assert errors
        assert WRONG_PASSWORD not in " ".join(errors)
        assert not (tmp_path / "wrong_signed.pdf").exists()

    def test_dry_run_rejects_p12_before_prompting(self, tmp_path: Path, p12_bundle, monkeypatch):
        from pdfsigner.main import main

        p12, _password = p12_bundle
        pdf = _make_pdf(tmp_path / "dry.pdf")
        _sign_module, errors = _capture_errors(monkeypatch)
        assert _sign_dry_run(_args(p12), [pdf]) == 1
        assert any("dry-run" in message.lower() for message in errors)

        monkeypatch.setattr(
            "pdfsigner.cli.utils.getpass.getpass",
            lambda prompt: (_ for _ in ()).throw(AssertionError("must not prompt")),
        )
        with patch.object(
            sys,
            "argv",
            ["pdfsigner", "--dry-run", "sign", str(pdf), "--p12", str(p12)],
        ):
            assert main() == 1
        assert not (tmp_path / "dry_signed.pdf").exists()

    def test_cert_flag_conflicts_with_p12(self, tmp_path: Path, p12_bundle, monkeypatch):
        p12, _password = p12_bundle
        pdf = _make_pdf(tmp_path / "cert-conflict.pdf")
        _patch_cli_environment(monkeypatch)
        _sign_module, errors = _capture_errors(monkeypatch)
        args = _args(p12, extra={"cert": 1})
        assert _sign_real(args, [pdf]) == 1
        assert any("--cert" in message for message in errors)


def test_parser_accepts_p12_with_password_sources_and_redacts_argv(tmp_path: Path, monkeypatch):
    from pdfsigner.main import main

    captured: dict[str, object] = {}

    def fake_cmd_sign(args):
        captured["args"] = args
        return 0

    monkeypatch.setattr("pdfsigner.main.cmd_sign", fake_cmd_sign)
    pw_path = tmp_path / "pw.txt"
    p12 = tmp_path / "signer.p12"
    with patch.object(
        sys,
        "argv",
        [
            "pdfsigner",
            "sign",
            "document.pdf",
            "--p12",
            str(p12),
            "--password-file",
            str(pw_path),
        ],
    ):
        assert main() == 0
    args = captured["args"]
    assert args.p12 == p12
    assert args.password_file == pw_path
    assert not hasattr(args, "password")
