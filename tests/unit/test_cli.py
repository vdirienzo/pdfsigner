"""
test_cli.py - Tests for CLI commands

Author: Homero Thompson del Lago del Terror
"""

import io
import sys
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import fitz
import pytest
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions

from pdfsigner.cli.sign import _sign_dry_run, _sign_real
from pdfsigner.cli.utils import collect_pdf_passwords
from pdfsigner.core.mock.mock_batch import MockBatchResult
from pdfsigner.core.signer.batch_manager import BatchManager, BatchResult
from pdfsigner.core.signer.pdf_signer import PDFSigner, SigningResult
from pdfsigner.core.signer.signature_fields import list_signature_fields
from pdfsigner.main import main
from tests.fixtures.form_pdf import create_pdf_with_fields
from tests.fixtures.test_certificates import create_basic_pkcs12


def _make_pdf(path: Path, text: str = "CLI PDF") -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=600)
        page.insert_text((72, 72), text)
        doc.save(str(path))
    finally:
        doc.close()
    return path


def _make_encrypted_pdf(
    path: Path,
    *,
    user_pw: str = "pdf-secret",
    owner_pw: str = "owner-secret",
    permissions: int | None = None,
) -> Path:
    doc = fitz.open()
    try:
        page = doc.new_page(width=400, height=600)
        page.insert_text((72, 72), "Encrypted CLI PDF")
        kwargs = {
            "encryption": fitz.PDF_ENCRYPT_AES_256,
            "owner_pw": owner_pw,
            "user_pw": user_pw,
        }
        if permissions is not None:
            kwargs["permissions"] = permissions
        doc.save(str(path), **kwargs)
    finally:
        doc.close()
    return path


def _make_encrypted_field_pdf(
    path: Path,
    *,
    field_name: str = "Sig1",
    user_pw: str = "pdf-secret",
    owner_pw: str = "owner-secret",
    permissions: StandardPermissions = StandardPermissions.ALLOW_FORM_FILLING,
) -> Path:
    return create_pdf_with_fields(
        path,
        [{"name": field_name, "page": 0, "rect": (72, 72, 272, 132)}],
        pages=1,
        user_password=user_pw,
        owner_password=owner_pw,
        permissions=permissions,
    )


class TestCLIMain:
    """Tests for main CLI."""

    def test_cli_no_args_shows_help(self, capsys):
        """Test CLI without arguments shows help."""
        with patch.object(sys, "argv", ["pdfsigner"]):
            result = main()

        captured = capsys.readouterr()
        assert result == 0
        assert "PDFSigner" in captured.out or "sign" in captured.out

    def test_cli_help_flag(self, capsys):
        """Test CLI --help flag."""
        with patch.object(sys, "argv", ["pdfsigner", "--help"]):
            with pytest.raises(SystemExit) as exc_info:
                main()

        assert exc_info.value.code == 0

    def test_cli_dry_run_flag_recognized(self):
        """Test CLI --dry-run flag is recognized."""
        with patch.object(sys, "argv", ["pdfsigner", "--dry-run"]):
            # Should not raise error for unknown flag
            result = main()
            assert result == 0


class TestSignCommand:
    """Tests for sign command."""

    def test_sign_help(self, capsys):
        """Test sign command help."""
        with patch.object(sys, "argv", ["pdfsigner", "sign", "--help"]):
            with pytest.raises(SystemExit) as exc_info:
                main()

        assert exc_info.value.code == 0
        output = capsys.readouterr().out
        for flag in (
            "--visible",
            "--page",
            "--template",
            "--position",
            "--tsa-url",
            "--output-dir",
            "--report",
            "--no-ltv",
            "--field",
            "--skip-blocked",
            "--qr-code",
        ):
            assert flag in output

    def test_sign_no_files_shows_error(self, capsys):
        """Test sign without files shows error."""
        with patch.object(sys, "argv", ["pdfsigner", "sign"]):
            with pytest.raises(SystemExit) as exc_info:
                main()

        # argparse exits with code 2 for missing required args
        assert exc_info.value.code == 2

    def test_sign_nonexistent_file(self, capsys, temp_dir):
        """Test sign with non-existent file."""
        with patch.object(sys, "argv", ["pdfsigner", "sign", "nonexistent.pdf"]):
            result = main()

        # Should handle gracefully (might return error code or print message)
        assert result != 0 or "not found" in capsys.readouterr().out.lower()


class TestValidateCommand:
    """Tests for validate command."""

    def test_validate_help(self, capsys):
        """Test validate command help."""
        with patch.object(sys, "argv", ["pdfsigner", "validate", "--help"]):
            with pytest.raises(SystemExit) as exc_info:
                main()

        assert exc_info.value.code == 0

    def test_validate_no_files_shows_error(self, capsys):
        """Test validate without files shows error."""
        with patch.object(sys, "argv", ["pdfsigner", "validate"]):
            with pytest.raises(SystemExit) as exc_info:
                main()

        # argparse exits with code 2 for missing required args
        assert exc_info.value.code == 2


class TestValidateCommandPasswords:
    @staticmethod
    def _args(files: list[Path], *, password_stdin: bool = False) -> SimpleNamespace:
        return SimpleNamespace(
            files=files,
            recursive=False,
            verbose=False,
            password_stdin=password_stdin,
        )

    def test_validate_help_offers_password_stdin_without_password_flag(self, capsys):
        with patch.object(sys, "argv", ["pdfsigner", "validate", "--help"]):
            with pytest.raises(SystemExit):
                main()
        output = capsys.readouterr().out
        assert "--password-stdin" in output
        assert "--password " not in output
        assert "--password=" not in output

    def test_validate_non_tty_reports_password_error_and_continues(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.cli.validate import cmd_validate

        plain = _make_pdf(tmp_path / "plain.pdf")
        locked = _make_encrypted_pdf(tmp_path / "locked.pdf")
        monkeypatch.setattr("pdfsigner.cli.utils.stdin_is_interactive", lambda: False)

        def fail_prompt(prompt):
            raise AssertionError("getpass must not run in non-TTY mode")

        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fail_prompt)

        code = cmd_validate(self._args([plain, locked]))

        output = capsys.readouterr().out
        assert code == 1
        assert "plain.pdf" in output
        assert "No signatures" in output
        assert "locked.pdf" in output
        assert "password" in output.lower()

    def test_validate_retries_interactively_until_password_works(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.cli.validate import cmd_validate

        locked = _make_encrypted_pdf(tmp_path / "locked.pdf")
        responses = iter(["wrong-password", "pdf-secret"])
        prompts: list[str] = []

        def fake_getpass(prompt):
            prompts.append(prompt)
            return next(responses)

        monkeypatch.setattr("pdfsigner.cli.utils.stdin_is_interactive", lambda: True)
        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fake_getpass)

        code = cmd_validate(self._args([locked]))

        output = capsys.readouterr().out
        assert code == 0
        assert len(prompts) == 2
        assert "Incorrect PDF password for locked.pdf." in output
        assert "No signatures" in output
        assert "wrong-password" not in output
        assert "pdf-secret" not in output

    def test_validate_password_stdin_reads_password_without_prompt(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.cli.validate import cmd_validate

        locked = _make_encrypted_pdf(tmp_path / "locked.pdf")
        monkeypatch.setattr(sys, "stdin", io.StringIO("pdf-secret\n"))

        def fail_prompt(prompt):
            raise AssertionError("getpass must not run with --password-stdin")

        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fail_prompt)

        code = cmd_validate(self._args([locked], password_stdin=True))

        output = capsys.readouterr().out
        assert code == 0
        assert "No signatures" in output
        assert "pdf-secret" not in output

    def test_validate_password_stdin_wrong_password_reports_error(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.cli.validate import cmd_validate

        locked = _make_encrypted_pdf(tmp_path / "locked.pdf")
        monkeypatch.setattr(sys, "stdin", io.StringIO("wrong-secret\n"))

        code = cmd_validate(self._args([locked], password_stdin=True))

        output = capsys.readouterr().out
        assert code == 1
        assert "password" in output.lower()
        assert "incorrect" in output.lower()
        assert "wrong-secret" not in output

    def test_validate_password_stdin_blank_is_treated_as_missing(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.cli.validate import cmd_validate

        locked = _make_encrypted_pdf(tmp_path / "locked.pdf")
        monkeypatch.setattr(sys, "stdin", io.StringIO("\n"))

        code = cmd_validate(self._args([locked], password_stdin=True))

        output = capsys.readouterr().out
        assert code == 1
        assert "password" in output.lower()

    def test_validate_plain_pdf_does_not_prompt(self, tmp_path, monkeypatch, capsys):
        from pdfsigner.cli.validate import cmd_validate

        plain = _make_pdf(tmp_path / "plain.pdf")
        monkeypatch.setattr("pdfsigner.cli.utils.stdin_is_interactive", lambda: True)

        def fail_prompt(prompt):
            raise AssertionError("plain PDFs must not prompt")

        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fail_prompt)

        code = cmd_validate(self._args([plain]))

        assert code == 0
        assert "No signatures" in capsys.readouterr().out


class TestListCertsCommand:
    """Tests for list-certs command."""

    def test_list_certs_help(self, capsys):
        """Test list-certs command help."""
        with patch.object(sys, "argv", ["pdfsigner", "list-certs", "--help"]):
            with pytest.raises(SystemExit) as exc_info:
                main()

        assert exc_info.value.code == 0


class TestDryRunMode:
    """Tests for dry-run mode."""

    @patch("pdfsigner.main.cmd_sign")
    def test_dry_run_propagates_to_sign(self, mock_cmd_sign, temp_dir: Path):
        """Test dry-run mode propagates to sign command."""
        # Create test PDF
        pdf_path = temp_dir / "test.pdf"
        pdf_path.write_bytes(b"%PDF-1.4\n%%EOF")

        mock_cmd_sign.return_value = 0

        with patch.object(sys, "argv", ["pdfsigner", "--dry-run", "sign", str(pdf_path)]):
            main()

        # cmd_sign should have been called
        mock_cmd_sign.assert_called_once()


class TestSignCommandPdfPasswords:
    def test_sign_help_has_no_password_option(self, capsys):
        import re

        with patch.object(sys, "argv", ["pdfsigner", "sign", "--help"]):
            with pytest.raises(SystemExit):
                main()
        output = capsys.readouterr().out
        assert not re.search(r"--password(?![\w-])", output)
        assert "--password-file" in output
        assert "--password-stdin" in output

    def test_collect_pdf_passwords_prompts_only_encrypted(self, tmp_path, monkeypatch, capsys):
        plain = _make_pdf(tmp_path / "plain.pdf")
        empty_user = _make_encrypted_pdf(tmp_path / "empty.pdf", user_pw="")
        secret = _make_encrypted_pdf(tmp_path / "secret.pdf")
        prompts: list[str] = []

        def fake_getpass(prompt):
            prompts.append(prompt)
            return "pdf-secret"

        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fake_getpass)
        passwords, failures = collect_pdf_passwords([plain, empty_user, secret])

        assert failures == {}
        assert passwords == {secret.resolve(): "pdf-secret"}
        assert len(prompts) == 1
        assert "secret.pdf" in prompts[0]

    def test_collect_pdf_passwords_retries_incorrect_then_succeeds(
        self, tmp_path, monkeypatch, capsys
    ):
        secret = _make_encrypted_pdf(tmp_path / "retry.pdf")
        responses = iter(["wrong-password", "pdf-secret"])

        monkeypatch.setattr(
            "pdfsigner.cli.utils.getpass.getpass",
            lambda prompt: next(responses),
        )
        passwords, failures = collect_pdf_passwords([secret])

        assert failures == {}
        assert passwords == {secret.resolve(): "pdf-secret"}
        out = capsys.readouterr().out
        assert "Incorrect PDF password for retry.pdf." in out

    def test_collect_pdf_passwords_cancel_empty_and_interrupt_skip_file(
        self, tmp_path, monkeypatch
    ):
        plain = _make_pdf(tmp_path / "plain.pdf")
        empty_cancel = _make_encrypted_pdf(tmp_path / "empty-cancel.pdf")
        interrupted = _make_encrypted_pdf(tmp_path / "interrupted.pdf")

        def fake_getpass(prompt):
            if "empty-cancel.pdf" in prompt:
                return ""
            if "interrupted.pdf" in prompt:
                raise KeyboardInterrupt
            raise AssertionError("plain PDF must not prompt")

        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fake_getpass)
        passwords, failures = collect_pdf_passwords([plain, empty_cancel, interrupted])

        assert passwords == {}
        assert failures == {
            empty_cancel.resolve(): "Password required",
            interrupted.resolve(): "Password required",
        }

    def test_collect_pdf_passwords_prompts_owner_for_restricted_permissions(
        self, tmp_path, monkeypatch
    ):
        restricted = _make_encrypted_pdf(
            tmp_path / "restricted.pdf",
            permissions=int(fitz.PDF_PERM_PRINT),
        )
        prompts: list[str] = []
        responses = iter(["pdf-secret", "owner-secret"])

        def fake_getpass(prompt):
            prompts.append(prompt)
            return next(responses)

        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fake_getpass)
        passwords, failures = collect_pdf_passwords([restricted])

        assert failures == {}
        assert passwords == {restricted.resolve(): "owner-secret"}
        assert len(prompts) == 2
        assert "restricted.pdf" in prompts[0]
        assert "owner password" in prompts[1].lower()

    def test_collect_pdf_passwords_empty_user_restricted_prompts_owner(
        self, tmp_path, monkeypatch, capsys
    ):
        restricted = _make_encrypted_pdf(
            tmp_path / "empty-restricted.pdf",
            user_pw="",
            permissions=int(fitz.PDF_PERM_PRINT),
        )
        prompts: list[str] = []

        def fake_getpass(prompt):
            prompts.append(prompt)
            return "owner-secret"

        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fake_getpass)
        passwords, failures = collect_pdf_passwords([restricted])

        assert failures == {}
        assert passwords == {restricted.resolve(): "owner-secret"}
        assert len(prompts) == 1
        assert "owner password" in prompts[0].lower()
        out = capsys.readouterr().out
        assert "opens without a password but does not allow signing" in out

    def test_collect_pdf_passwords_existing_field_allows_form_fill_user_password(
        self, tmp_path, monkeypatch
    ):
        pdf = _make_encrypted_field_pdf(tmp_path / "form-fill.pdf")
        prompts: list[str] = []

        def fake_getpass(prompt):
            prompts.append(prompt)
            return "pdf-secret"

        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fake_getpass)
        passwords, failures = collect_pdf_passwords([pdf], create_new_field=False)

        assert failures == {}
        assert passwords == {pdf.resolve(): "pdf-secret"}
        assert len(prompts) == 1
        assert "owner password" not in prompts[0].lower()

    def test_collect_pdf_passwords_new_field_requires_modification_owner(
        self, tmp_path, monkeypatch
    ):
        pdf = _make_encrypted_field_pdf(tmp_path / "form-fill-only.pdf")
        prompts: list[str] = []
        responses = iter(["pdf-secret", "owner-secret"])

        def fake_getpass(prompt):
            prompts.append(prompt)
            return next(responses)

        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fake_getpass)
        passwords, failures = collect_pdf_passwords([pdf], create_new_field=True)

        assert failures == {}
        assert passwords == {pdf.resolve(): "owner-secret"}
        assert len(prompts) == 2
        assert "owner password" in prompts[1].lower()

    def test_dry_run_sign_does_not_prompt_and_passes_all_files(self, tmp_path, monkeypatch):
        plain = _make_pdf(tmp_path / "plain.pdf")
        secret = _make_encrypted_pdf(tmp_path / "secret.pdf")
        captured: dict[str, object] = {}

        class FakeMockBatchManager:
            def __init__(self, *args, **kwargs):
                pass

            def sign_batch(self, **kwargs):
                captured.update(kwargs)
                return MockBatchResult(
                    successful=len(kwargs["files"]),
                    failed=0,
                    all_successful=True,
                    errors={},
                    results=[],
                )

        def fail_getpass(prompt):
            raise AssertionError(f"dry-run must not prompt for passwords: {prompt}")

        monkeypatch.setattr("pdfsigner.core.mock.MockBatchManager", FakeMockBatchManager)
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fail_getpass)
        args = SimpleNamespace(
            page="last",
            visible=False,
            qr_code=False,
            overwrite=True,
            field="ExistingField",
        )

        result = _sign_dry_run(args, [plain, secret])

        assert result == 0
        assert captured["files"] == [plain, secret]
        assert captured["passwords"] == {}
        assert captured["overwrite"] is True
        assert captured["field_name"] == "ExistingField"

    def test_dry_run_encrypted_pdf_is_copied_with_warning_without_prompt(
        self, tmp_path, monkeypatch, capsys
    ):
        encrypted = _make_encrypted_pdf(tmp_path / "locked.pdf")
        original = encrypted.read_bytes()

        def fail_getpass(prompt):
            raise AssertionError(f"dry-run must not prompt for passwords: {prompt}")

        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr("pdfsigner.cli.utils.getpass.getpass", fail_getpass)
        monkeypatch.setattr("pdfsigner.core.mock.mock_batch.time.sleep", lambda _s: None)
        args = SimpleNamespace(
            page="last",
            visible=True,
            qr_code=False,
            overwrite=False,
            field=None,
        )

        result = _sign_dry_run(args, [encrypted])

        assert result == 0
        output = tmp_path / "locked_signed.pdf"
        assert output.exists()
        assert output.read_bytes() == original
        out = capsys.readouterr().out
        assert "Dry-run: encrypted PDF simulated without password" in out
        assert "Enter the password" not in out

    def test_real_sign_passes_passwords_field_and_overwrite(self, tmp_path, monkeypatch):
        pdf = _make_encrypted_pdf(tmp_path / "real.pdf")
        captured: dict[str, object] = {}

        class FakeHandler:
            def initialize(self):
                pass

            def connect_token(self):
                pass

            def get_available_tokens(self):
                return ["Token"]

            def authenticate(self, pin):
                self.pin = pin

            def close(self):
                pass

        class FakeSelector:
            def __init__(self, handler):
                pass

            def get_valid_certificates(self):
                return [
                    SimpleNamespace(
                        display_name="Signer",
                        days_until_expiry=100,
                        is_expiring_soon=False,
                        info=SimpleNamespace(pkcs11_id=b"cert-id"),
                    )
                ]

        class FakeBatchManager:
            def __init__(self, handler, lta_handler):
                pass

            def sign_batch(self, **kwargs):
                captured.update(kwargs)
                return BatchResult(total=1, successful=1, failed=0, results=[])

        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", FakeHandler)
        monkeypatch.setattr("pdfsigner.cli.sign.CertificateSelector", FakeSelector)
        monkeypatch.setattr("pdfsigner.cli.sign.BatchManager", FakeBatchManager)
        monkeypatch.setattr(
            "pdfsigner.cli.sign.create_lta_handler_from_settings",
            lambda: None,
        )
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr(
            "pdfsigner.cli.sign.collect_pdf_passwords",
            lambda files, **kwargs: ({pdf.resolve(): "pdf-secret"}, {}),
        )
        args = SimpleNamespace(
            cert=None,
            page="last",
            visible=False,
            qr_code=False,
            reason="Approval",
            location="CABA",
            contact="a@b.c",
            overwrite=True,
            field="ExistingField",
            scan_phi=False,
        )

        result = _sign_real(args, [pdf])

        assert result == 0
        assert captured["pdf_files"] == [pdf]
        assert captured["passwords"] == {pdf.resolve(): "pdf-secret"}
        assert captured["field_name"] == "ExistingField"
        assert captured["overwrite"] is True

    def test_real_sign_skips_file_with_password_failure_without_crashing(
        self, tmp_path, monkeypatch, capsys
    ):
        plain = _make_pdf(tmp_path / "plain.pdf")
        locked = _make_encrypted_pdf(tmp_path / "locked.pdf")
        captured: dict[str, object] = {}
        returned: list[BatchResult] = []

        class FakeHandler:
            def initialize(self):
                pass

            def connect_token(self):
                pass

            def get_available_tokens(self):
                return ["Token"]

            def authenticate(self, pin):
                self.pin = pin

            def close(self):
                pass

        class FakeSelector:
            def __init__(self, handler):
                pass

            def get_valid_certificates(self):
                return [
                    SimpleNamespace(
                        display_name="Signer",
                        days_until_expiry=100,
                        is_expiring_soon=False,
                        info=SimpleNamespace(pkcs11_id=b"cert-id"),
                    )
                ]

        class FakeBatchManager:
            def __init__(self, handler, lta_handler):
                pass

            def sign_batch(self, **kwargs):
                captured.update(kwargs)
                result = BatchResult(
                    total=len(kwargs["pdf_files"]),
                    successful=len(kwargs["pdf_files"]),
                    failed=0,
                    results=[
                        SigningResult(
                            success=True,
                            input_path=path,
                            output_path=path.with_name(f"{path.stem}_signed.pdf"),
                        )
                        for path in kwargs["pdf_files"]
                    ],
                )
                returned.append(result)
                return result

        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", FakeHandler)
        monkeypatch.setattr("pdfsigner.cli.sign.CertificateSelector", FakeSelector)
        monkeypatch.setattr("pdfsigner.cli.sign.BatchManager", FakeBatchManager)
        monkeypatch.setattr(
            "pdfsigner.cli.sign.create_lta_handler_from_settings",
            lambda: None,
        )
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr(
            "pdfsigner.cli.sign.collect_pdf_passwords",
            lambda files, **kwargs: ({}, {locked.resolve(): "Password required"}),
        )
        args = SimpleNamespace(
            cert=None,
            page="last",
            visible=False,
            qr_code=False,
            reason=None,
            location=None,
            contact=None,
            overwrite=False,
            field=None,
            scan_phi=False,
        )

        result = _sign_real(args, [plain, locked])

        assert result == 1
        assert captured["pdf_files"] == [plain]
        assert captured["passwords"] == {}
        assert len(returned) == 1
        batch_result = returned[0]
        assert batch_result.total == 2
        assert batch_result.successful == 1
        assert batch_result.failed == 1
        assert batch_result.all_successful is False
        assert batch_result.get_failed_files() == [(locked.resolve(), "Password required")]
        out = capsys.readouterr().out
        assert "Password required" in out
        assert "1 successful, 1 failed" in out

    def test_real_sign_prints_per_file_warnings_on_success(self, tmp_path, monkeypatch, capsys):
        pdf = _make_pdf(tmp_path / "warnings.pdf")
        warnings = [
            "LTV skipped: encrypted PDF",
            "LTV warning: incomplete certificate chain "
            "(missing issuer or root certificates); embedding available certificates",
        ]

        class FakeHandler:
            def initialize(self):
                pass

            def connect_token(self):
                pass

            def get_available_tokens(self):
                return ["Token"]

            def authenticate(self, pin):
                self.pin = pin

            def close(self):
                pass

        class FakeSelector:
            def __init__(self, handler):
                pass

            def get_valid_certificates(self):
                return [
                    SimpleNamespace(
                        display_name="Signer",
                        days_until_expiry=100,
                        is_expiring_soon=False,
                        info=SimpleNamespace(pkcs11_id=b"cert-id"),
                    )
                ]

        class FakeBatchManager:
            def __init__(self, handler, lta_handler):
                pass

            def sign_batch(self, **kwargs):
                path = kwargs["pdf_files"][0]
                return BatchResult(
                    total=1,
                    successful=1,
                    failed=0,
                    results=[
                        SigningResult(
                            success=True,
                            input_path=path,
                            output_path=path.with_name(f"{path.stem}_signed.pdf"),
                            warnings=list(warnings),
                        )
                    ],
                )

        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", FakeHandler)
        monkeypatch.setattr("pdfsigner.cli.sign.CertificateSelector", FakeSelector)
        monkeypatch.setattr("pdfsigner.cli.sign.BatchManager", FakeBatchManager)
        monkeypatch.setattr("pdfsigner.cli.sign.create_lta_handler_from_settings", lambda: None)
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr(
            "pdfsigner.cli.sign.collect_pdf_passwords",
            lambda files, **kwargs: ({}, {}),
        )
        args = SimpleNamespace(
            cert=None,
            page="last",
            visible=False,
            qr_code=False,
            reason=None,
            location=None,
            contact=None,
            overwrite=False,
            field=None,
            scan_phi=False,
        )

        result = _sign_real(args, [pdf])

        assert result == 0
        out = capsys.readouterr().out
        assert "warnings.pdf" in out
        assert "LTV skipped: encrypted PDF" in out
        assert "incomplete certificate chain" in out


class TestSignCommandFieldOption:
    def test_sign_help_shows_field_option(self, capsys):
        with patch.object(sys, "argv", ["pdfsigner", "sign", "--help"]):
            with pytest.raises(SystemExit) as exc_info:
                main()
        assert exc_info.value.code == 0
        assert "--field" in capsys.readouterr().out

    def test_main_parser_forwards_field_argument(self, monkeypatch, tmp_path):
        pdf = _make_pdf(tmp_path / "doc.pdf")
        captured: dict[str, object] = {}

        def fake_cmd_sign(args):
            captured["field"] = args.field
            captured["files"] = args.files
            return 0

        monkeypatch.setattr("pdfsigner.main.cmd_sign", fake_cmd_sign)
        with patch.object(
            sys,
            "argv",
            ["pdfsigner", "--dry-run", "sign", str(pdf), "--field", "Sig1"],
        ):
            result = main()
        assert result == 0
        assert captured["field"] == "Sig1"
        assert captured["files"] == [pdf]

    def _patch_real_sign_dependencies(self, monkeypatch, tmp_path, signer):
        class FakeHandler:
            def initialize(self):
                pass

            def connect_token(self):
                pass

            def get_available_tokens(self):
                return ["Token"]

            def authenticate(self, pin):
                self.pin = pin

            def close(self):
                pass

        class FakeSelector:
            def __init__(self, handler):
                pass

            def get_valid_certificates(self):
                return [
                    SimpleNamespace(
                        display_name="Signer",
                        days_until_expiry=100,
                        is_expiring_soon=False,
                        info=SimpleNamespace(pkcs11_id=b"cert-id"),
                    )
                ]

        class RealBatchManager(BatchManager):
            def __init__(self, handler, lta_handler):
                super().__init__(signer=signer)

        settings = SimpleNamespace(
            output_suffix="_signed",
            output_overwrite=False,
            ltv_enabled=False,
            ltv_fail_open=True,
            ltv_ocsp_timeout=10,
            ltv_crl_timeout=30,
            ltv_prefer_ocsp=True,
            archive_ts_enabled=False,
            archive_ts_auto=False,
            tsa_url="",
            archive_ts_tsa_urls=[],
            signature_template="",
        )
        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", FakeHandler)
        monkeypatch.setattr("pdfsigner.cli.sign.CertificateSelector", FakeSelector)
        monkeypatch.setattr("pdfsigner.cli.sign.BatchManager", RealBatchManager)
        monkeypatch.setattr(
            "pdfsigner.cli.sign.create_lta_handler_from_settings",
            lambda: None,
        )
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr(
            "pdfsigner.cli.sign.collect_pdf_passwords",
            lambda files, **kwargs: ({}, {}),
        )
        monkeypatch.setattr("pdfsigner.core.signer.pdf_signer.get_settings", lambda: settings)
        monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
        monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)

    @staticmethod
    def _args(field_name: str) -> SimpleNamespace:
        return SimpleNamespace(
            cert=None,
            page="last",
            visible=False,
            qr_code=False,
            reason=None,
            location=None,
            contact=None,
            overwrite=False,
            field=field_name,
            scan_phi=False,
        )

    def test_real_sign_fills_existing_field_without_creating_another(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer

        p12_path, password = create_basic_pkcs12(tmp_path / "signer.p12")
        signer = create_pkcs12_signer(p12_path, password)
        self._patch_real_sign_dependencies(monkeypatch, tmp_path, signer)
        pdf = create_pdf_with_fields(
            tmp_path / "with_field.pdf",
            [{"name": "Sig1", "page": 0, "rect": (72, 72, 272, 132)}],
            pages=1,
        )
        original = pdf.read_bytes()

        result = _sign_real(self._args("Sig1"), [pdf])

        assert result == 0, capsys.readouterr().out
        output = tmp_path / "with_field_signed.pdf"
        assert output.exists()
        assert output.read_bytes().startswith(original)
        fields = list_signature_fields(output)
        assert [field.name for field in fields] == ["Sig1"]
        assert fields[0].is_signed is True
        assert list_signature_fields(pdf)[0].is_signed is False

    def test_real_sign_existing_field_encrypted_uses_form_fill_user_password(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer

        p12_path, password = create_basic_pkcs12(tmp_path / "signer.p12")
        signer = create_pkcs12_signer(p12_path, password)
        self._patch_real_sign_dependencies(monkeypatch, tmp_path, signer)
        pdf = _make_encrypted_field_pdf(tmp_path / "encrypted_field.pdf")
        collected: dict[str, object] = {}

        def collecting_passwords(files, *, create_new_field=True):
            collected["create_new_field"] = create_new_field
            return collect_pdf_passwords(files, create_new_field=create_new_field)

        monkeypatch.setattr("pdfsigner.cli.sign.collect_pdf_passwords", collecting_passwords)
        monkeypatch.setattr(
            "pdfsigner.cli.utils.getpass.getpass",
            lambda prompt: "pdf-secret",
        )

        result = _sign_real(self._args("Sig1"), [pdf])

        assert result == 0, capsys.readouterr().out
        assert collected["create_new_field"] is False
        output = tmp_path / "encrypted_field_signed.pdf"
        assert output.exists()
        fields = list_signature_fields(output, password="pdf-secret")  # noqa: S106
        assert [field.name for field in fields] == ["Sig1"]
        assert fields[0].is_signed is True

    def test_real_sign_missing_field_fails_clearly_without_output(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer

        p12_path, password = create_basic_pkcs12(tmp_path / "signer.p12")
        signer = create_pkcs12_signer(p12_path, password)
        self._patch_real_sign_dependencies(monkeypatch, tmp_path, signer)
        pdf = create_pdf_with_fields(
            tmp_path / "missing_field.pdf",
            [{"name": "Sig1", "page": 0}],
            pages=1,
        )

        result = _sign_real(self._args("NoSuchField"), [pdf])

        assert result == 1
        output = tmp_path / "missing_field_signed.pdf"
        assert not output.exists()
        assert not list(tmp_path.glob(".*.tmp.*"))
        stdout = capsys.readouterr().out
        assert "missing_field.pdf" in stdout
        assert "NoSuchField" in stdout
        assert "not found" in stdout.lower()


class TestCLISignAppearanceDefaults:
    def _settings(self, **overrides):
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
            "default_visible": True,
            "default_page": "first",
            "signature_width_mm": 50,
            "signature_height_mm": 20,
            "signature_image_path": None,
            "qr_enabled": False,
            "qr_position": "left",
            "signature_template": "corporate",
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    def test_parser_leaves_page_visible_and_qr_unset_by_default(self, monkeypatch, tmp_path):
        pdf = _make_pdf(tmp_path / "doc.pdf")
        captured: dict[str, object] = {}

        def fake_cmd_sign(args):
            captured["args"] = args
            return 0

        monkeypatch.setattr("pdfsigner.main.cmd_sign", fake_cmd_sign)
        with patch.object(sys, "argv", ["pdfsigner", "sign", str(pdf)]):
            assert main() == 0

        args = captured["args"]
        assert args.page is None
        assert args.visible is None
        assert args.qr_code is None

    def test_real_sign_omitted_flags_apply_settings_defaults(self, tmp_path, monkeypatch):
        pdf = _make_pdf(tmp_path / "defaults.pdf")
        captured: dict[str, object] = {}

        class FakeHandler:
            def initialize(self):
                pass

            def connect_token(self):
                pass

            def get_available_tokens(self):
                return ["Token"]

            def authenticate(self, pin):
                self.pin = pin

            def close(self):
                pass

        class FakeSelector:
            def __init__(self, handler):
                pass

            def get_valid_certificates(self):
                return [
                    SimpleNamespace(
                        display_name="Signer",
                        days_until_expiry=100,
                        is_expiring_soon=False,
                        info=SimpleNamespace(pkcs11_id=b"cert-id"),
                    )
                ]

        class FakeBatchManager:
            def __init__(self, handler, lta_handler):
                pass

            def sign_batch(self, **kwargs):
                captured.update(kwargs)
                return BatchResult(total=1, successful=1, failed=0, results=[])

        settings = self._settings()
        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: settings)
        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", FakeHandler)
        monkeypatch.setattr("pdfsigner.cli.sign.CertificateSelector", FakeSelector)
        monkeypatch.setattr("pdfsigner.cli.sign.BatchManager", FakeBatchManager)
        monkeypatch.setattr("pdfsigner.cli.sign.create_lta_handler_from_settings", lambda: None)
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr(
            "pdfsigner.cli.sign.collect_pdf_passwords",
            lambda files, **kwargs: ({}, {}),
        )
        args = SimpleNamespace(
            cert=None,
            page=None,
            visible=None,
            qr_code=None,
            reason=None,
            location=None,
            contact=None,
            overwrite=False,
            field=None,
            scan_phi=False,
        )

        result = _sign_real(args, [pdf])

        assert result == 0
        appearance = captured["appearance"]
        assert appearance.visible is True
        assert appearance.page == "first"
        assert appearance.template == "corporate"
        assert appearance.width_mm == 60
        assert appearance.height_mm == 25

    def test_real_sign_explicit_flags_override_settings(self, tmp_path, monkeypatch):
        pdf = _make_pdf(tmp_path / "override.pdf")
        captured: dict[str, object] = {}

        class FakeHandler:
            def initialize(self):
                pass

            def connect_token(self):
                pass

            def get_available_tokens(self):
                return ["Token"]

            def authenticate(self, pin):
                self.pin = pin

            def close(self):
                pass

        class FakeSelector:
            def __init__(self, handler):
                pass

            def get_valid_certificates(self):
                return [
                    SimpleNamespace(
                        display_name="Signer",
                        days_until_expiry=100,
                        is_expiring_soon=False,
                        info=SimpleNamespace(pkcs11_id=b"cert-id"),
                    )
                ]

        class FakeBatchManager:
            def __init__(self, handler, lta_handler):
                pass

            def sign_batch(self, **kwargs):
                captured.update(kwargs)
                return BatchResult(total=1, successful=1, failed=0, results=[])

        settings = self._settings(
            default_page="all",
            signature_template="",
            signature_width_mm=55,
            signature_height_mm=24,
            qr_enabled=False,
        )
        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: settings)
        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", FakeHandler)
        monkeypatch.setattr("pdfsigner.cli.sign.CertificateSelector", FakeSelector)
        monkeypatch.setattr("pdfsigner.cli.sign.BatchManager", FakeBatchManager)
        monkeypatch.setattr("pdfsigner.cli.sign.create_lta_handler_from_settings", lambda: None)
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr(
            "pdfsigner.cli.sign.collect_pdf_passwords",
            lambda files, **kwargs: ({}, {}),
        )
        args = SimpleNamespace(
            cert=None,
            page="2",
            visible=None,
            qr_code=True,
            reason=None,
            location=None,
            contact=None,
            overwrite=False,
            field=None,
            scan_phi=False,
        )

        result = _sign_real(args, [pdf])

        assert result == 0
        appearance = captured["appearance"]
        assert appearance.visible is True
        assert appearance.page == 1
        assert appearance.template == ""
        assert appearance.width_mm == 55
        assert appearance.height_mm == 24
        assert appearance.qr_enabled is True

    def test_dry_run_uses_resolved_appearance_defaults(self, tmp_path, monkeypatch):
        pdf = _make_pdf(tmp_path / "dry.pdf")
        captured: dict[str, object] = {}

        class FakeMockBatchManager:
            def __init__(self, *args, **kwargs):
                pass

            def sign_batch(self, **kwargs):
                captured.update(kwargs)
                return MockBatchResult(
                    successful=1,
                    failed=0,
                    all_successful=True,
                    errors={},
                    results=[],
                )

        settings = self._settings(default_page="first", signature_template="")
        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: settings)
        monkeypatch.setattr("pdfsigner.core.mock.MockBatchManager", FakeMockBatchManager)
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        args = SimpleNamespace(
            page=None,
            visible=None,
            qr_code=None,
            overwrite=False,
            field=None,
        )

        result = _sign_dry_run(args, [pdf])

        assert result == 0
        appearance = captured["appearance"]
        assert appearance.visible is True
        assert appearance.page == "first"
        assert appearance.template == ""
        assert captured["page"] == "first"


class TestCliPostSignVerification:
    def _patch_real_sign(self, monkeypatch, tmp_path, signer):
        from tests.unit.test_cli import TestSignCommandFieldOption

        TestSignCommandFieldOption()._patch_real_sign_dependencies(monkeypatch, tmp_path, signer)

    def _args(self):
        return SimpleNamespace(
            cert=None,
            page="last",
            visible=False,
            qr_code=False,
            reason=None,
            location=None,
            contact=None,
            overwrite=False,
            field=None,
            scan_phi=False,
        )

    def test_real_sign_prints_verification_status_and_pades_level(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer

        p12_path, password = create_basic_pkcs12(tmp_path / "signer.p12")
        signer = create_pkcs12_signer(p12_path, password)
        self._patch_real_sign(monkeypatch, tmp_path, signer)
        pdf = _make_pdf(tmp_path / "cli_verify.pdf")

        result = _sign_real(self._args(), [pdf])

        assert result == 0, capsys.readouterr().out
        output = tmp_path / "cli_verify_signed.pdf"
        assert output.exists()
        out = capsys.readouterr().out
        assert "cli_verify_signed.pdf" in out
        assert "untrusted" in out.lower()
        assert "B-B" in out

    def test_verification_failure_warns_but_preserves_signed_output_and_success(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
        from pdfsigner.core.validator.post_sign import SignedOutputVerification
        from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus

        p12_path, password = create_basic_pkcs12(tmp_path / "signer.p12")
        signer = create_pkcs12_signer(p12_path, password)
        self._patch_real_sign(monkeypatch, tmp_path, signer)
        monkeypatch.setattr(
            "pdfsigner.core.signer.pdf_signer.verify_signed_output",
            lambda *args, **kwargs: SignedOutputVerification(
                checked=True,
                signature_field="Signature1",
                valid=False,
                trusted=False,
                pades_level=PAdESLevel.UNKNOWN,
                status=SignatureStatus.INVALID,
                reasons=("Signature has been modified",),
                error=None,
            ),
        )
        pdf = _make_pdf(tmp_path / "cli_invalid.pdf")

        result = _sign_real(self._args(), [pdf])

        assert result == 0
        output = tmp_path / "cli_invalid_signed.pdf"
        assert output.exists()
        out = capsys.readouterr().out
        assert "verification failed" in out.lower()
        assert out.count("Signature has been modified") == 1

    def test_dry_run_prints_verification_skipped_warning(self, tmp_path, monkeypatch, capsys):
        from pdfsigner.core.mock import MockBatchManager

        pdf = _make_pdf(tmp_path / "dry_verify.pdf")
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr("pdfsigner.core.mock.mock_batch.time.sleep", lambda _s: None)
        monkeypatch.setattr(MockBatchManager, "sign_batch", MockBatchManager.sign_batch)
        args = SimpleNamespace(
            page="last",
            visible=True,
            qr_code=False,
            overwrite=False,
            field=None,
        )
        # Ensure the mock manager uses zero delay for speed.
        original_init = MockBatchManager.__init__

        def fast_init(self, *a, **k):
            original_init(self, *a, **k)
            self.delay = 0.0

        monkeypatch.setattr(MockBatchManager, "__init__", fast_init)

        result = _sign_dry_run(args, [pdf])

        assert result == 0
        assert (tmp_path / "dry_verify_signed.pdf").exists()
        out = capsys.readouterr().out
        assert out.count("Verification skipped: dry-run mode") == 1


class TestCLISignParityOptions:
    @staticmethod
    def _patch_real_sign_dependencies(monkeypatch, *, result_factory, lta_factory):
        class FakeHandler:
            def __init__(self):
                self.closed = False

            def initialize(self):
                pass

            def connect_token(self):
                pass

            def get_available_tokens(self):
                return ["Token"]

            def authenticate(self, pin):
                self.pin = pin

            def close(self):
                self.closed = True

        class FakeSelector:
            def __init__(self, handler):
                pass

            def get_valid_certificates(self):
                return [
                    SimpleNamespace(
                        display_name="Signer",
                        days_until_expiry=100,
                        is_expiring_soon=False,
                        info=SimpleNamespace(pkcs11_id=b"cert-id"),
                    )
                ]

        captured: dict[str, object] = {}

        class FakeBatchManager:
            def __init__(self, handler, lta_handler):
                captured["handler"] = handler
                captured["lta_handler"] = lta_handler

            def sign_batch(self, **kwargs):
                captured.update(kwargs)
                return result_factory(kwargs)

        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", FakeHandler)
        monkeypatch.setattr("pdfsigner.cli.sign.CertificateSelector", FakeSelector)
        monkeypatch.setattr("pdfsigner.cli.sign.BatchManager", FakeBatchManager)
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr(
            "pdfsigner.cli.sign.collect_pdf_passwords",
            lambda files, **kwargs: ({}, {}),
        )
        monkeypatch.setattr(
            "pdfsigner.cli.sign.create_lta_handler_from_settings",
            lta_factory,
        )
        return captured

    @staticmethod
    def _settings(**overrides):
        values = {
            "output_suffix": "_signed",
            "output_overwrite": False,
            "ltv_enabled": True,
            "ltv_fail_open": True,
            "ltv_ocsp_timeout": 10,
            "ltv_crl_timeout": 30,
            "ltv_prefer_ocsp": True,
            "archive_ts_enabled": False,
            "archive_ts_auto": False,
            "tsa_url": "https://8.8.8.8/configured",
            "archive_ts_tsa_urls": [],
            "dry_run": False,
            "default_visible": True,
            "default_page": "last",
            "signature_width_mm": 50,
            "signature_height_mm": 20,
            "signature_image_path": None,
            "qr_enabled": False,
            "qr_position": "left",
            "signature_template": "corporate",
            "signature_position": "auto",
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    def test_parser_exposes_defaults_and_forwards_all_parity_flags(
        self, tmp_path, monkeypatch, capsys
    ):
        captured: dict[str, object] = {}
        out_arg = str(tmp_path / "out")
        report_arg = str(tmp_path / "report.json")

        def fake_cmd_sign(args):
            captured["args"] = args
            return 0

        monkeypatch.setattr("pdfsigner.main.cmd_sign", fake_cmd_sign)
        argv = [
            "pdfsigner",
            "sign",
            "document.pdf",
            "--template",
            "minimal",
            "--position",
            "top_right",
            "--page",
            "all",
            "--tsa-url",
            "https://1.1.1.1/tsr",
            "--output-dir",
            out_arg,
            "--report",
            report_arg,
            "--no-ltv",
            "--visible",
            "--qr-code",
            "--field",
            "Sig1",
            "--reason",
            "Approval",
            "--location",
            "CABA",
            "--contact",
            "a@b.c",
        ]
        with patch.object(sys, "argv", argv):
            assert main() == 0

        args = captured["args"]
        assert args.template == "minimal"
        assert args.position == "top_right"
        assert args.page == "all"
        assert args.tsa_url == "https://1.1.1.1/tsr"
        assert args.output_dir == Path(out_arg)
        assert args.report == Path(report_arg)
        assert args.no_ltv is True
        assert args.visible is True
        assert args.qr_code is True
        assert args.field == "Sig1"
        assert args.reason == "Approval"
        assert args.location == "CABA"
        assert args.contact == "a@b.c"

        defaults: dict[str, object] = {}

        def capture_defaults(args):
            defaults.update(vars(args))
            return 0

        monkeypatch.setattr("pdfsigner.main.cmd_sign", capture_defaults)
        with patch.object(sys, "argv", ["pdfsigner", "sign", "document.pdf"]):
            assert main() == 0
        assert defaults["template"] is None
        assert defaults["position"] is None
        assert defaults["page"] is None
        assert defaults["tsa_url"] is None
        assert defaults["output_dir"] is None
        assert defaults["report"] is None
        assert defaults["no_ltv"] is False

    def test_parser_rejects_empty_output_dir(self, monkeypatch):
        def forbidden_cmd_sign(_args):
            raise AssertionError("argparse must reject empty --output-dir before command")

        monkeypatch.setattr("pdfsigner.main.cmd_sign", forbidden_cmd_sign)
        with patch.object(
            sys,
            "argv",
            ["pdfsigner", "sign", "document.pdf", "--output-dir", ""],
        ):
            with pytest.raises(SystemExit) as exc_info:
                main()
        assert exc_info.value.code == 2

    def test_parse_page_all_is_preserved(self):
        from pdfsigner.cli.sign import _parse_page

        assert _parse_page("all") == "all"
        assert _parse_page("first") == "first"
        assert _parse_page("last") == "last"
        assert _parse_page("2") == 1

    def test_real_sign_forwards_template_position_tsa_output_dir_ltv_and_writes_report(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.cli.sign import _sign_real
        from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
        from pdfsigner.core.validator.post_sign import SignedOutputVerification
        from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus

        pdf = _make_pdf(tmp_path / "source.pdf")
        out_dir = tmp_path / "nested-out"
        report_path = tmp_path / "reports" / "sign.json"
        output_path = out_dir / "source_signed.pdf"
        lta_calls: list[object] = []
        sentinel_handler = object()

        def lta_factory(*args, **kwargs):
            lta_calls.append(kwargs.get("tsa_url_override"))
            return sentinel_handler

        def result_factory(_kwargs):
            return BatchResult(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SigningResult(
                        success=True,
                        input_path=pdf,
                        output_path=output_path,
                        warnings=[
                            "No TSA configured warning",
                            "Signature intact, certificate untrusted",
                        ],
                        field_name="Sig1",
                        pades_level=PAdESLevel.B_T,
                        verification=SignedOutputVerification(
                            checked=True,
                            signature_field="Sig1",
                            valid=True,
                            trusted=False,
                            pades_level=PAdESLevel.B_T,
                            status=SignatureStatus.INTACT_UNTRUSTED,
                            reasons=("self-signed",),
                            error=None,
                        ),
                    )
                ],
            )

        settings = self._settings()
        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: settings)
        captured = self._patch_real_sign_dependencies(
            monkeypatch,
            result_factory=result_factory,
            lta_factory=lta_factory,
        )
        args = SimpleNamespace(
            cert=None,
            page="all",
            visible=None,
            qr_code=True,
            template="minimal",
            position="top_right",
            tsa_url="https://1.1.1.1/tsr",
            output_dir=out_dir,
            report=report_path,
            no_ltv=True,
            reason="Approval",
            location="CABA",
            contact="a@b.c",
            overwrite=False,
            field="Sig1",
            scan_phi=False,
        )

        assert _sign_real(args, [pdf]) == 0
        out = capsys.readouterr().out
        assert "1 file(s) signed successfully" in out

        appearance = captured["appearance"]
        assert appearance.visible is True
        assert appearance.template == "minimal"
        assert appearance.width_mm == 60
        assert appearance.height_mm == 12
        assert appearance.page == "all"
        assert appearance.qr_enabled is True
        assert appearance.position_preference is PositionPreference.TOP_RIGHT
        assert captured["template_override"] == "minimal"
        assert captured["output_dir"] == out_dir
        assert captured["embed_ltv"] is False
        assert captured["field_name"] == "Sig1"
        assert captured["lta_handler"] is sentinel_handler
        assert lta_calls == ["https://1.1.1.1/tsr"]

        report = __import__("json").loads(report_path.read_text(encoding="utf-8"))
        assert report["command"] == "sign"
        assert report["dry_run"] is False
        assert report["total"] == 1
        assert report["successful"] == 1
        assert report["failed"] == 0
        assert report["all_successful"] is True
        assert report["files"] == report["results"]
        entry = report["files"][0]
        assert entry["input_path"] == str(pdf)
        assert entry["input"] == str(pdf)
        assert entry["output_path"] == str(output_path)
        assert entry["output"] == str(output_path)
        assert entry["success"] is True
        assert entry["error"] is None
        assert entry["error_code"] is None
        assert entry["field_name"] == "Sig1"
        assert entry["pades_level"] == "B-T"
        assert entry["verification_skipped_reason"] is None
        assert entry["warnings"] == [
            "No TSA configured warning",
            "Signature intact, certificate untrusted",
        ]
        verification = entry["verification"]
        assert verification["checked"] is True
        assert verification["signature_field"] == "Sig1"
        assert verification["valid"] is True
        assert verification["trusted"] is False
        assert verification["pades_level"] == "B-T"
        assert verification["status"] == "intact_untrusted"
        assert verification["reasons"] == ["self-signed"]
        assert verification["error"] is None

    def test_real_sign_report_includes_failed_file_errors(self, tmp_path, monkeypatch):
        from pdfsigner.cli.sign import _sign_real

        pdf = _make_pdf(tmp_path / "failed.pdf")
        report_path = tmp_path / "failed-report.json"

        def result_factory(_kwargs):
            return BatchResult(
                total=1,
                successful=0,
                failed=1,
                results=[
                    SigningResult(
                        success=False,
                        input_path=pdf,
                        output_path=None,
                        error="TSA failed",
                        error_code="tsa_failed",
                        warnings=["Signature timestamp (TSA) failed"],
                    )
                ],
            )

        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: self._settings())
        captured = self._patch_real_sign_dependencies(
            monkeypatch,
            result_factory=result_factory,
            lta_factory=lambda *args, **kwargs: None,
        )
        args = SimpleNamespace(
            cert=None,
            page=None,
            visible=False,
            qr_code=None,
            reason=None,
            location=None,
            contact=None,
            overwrite=False,
            field=None,
            scan_phi=False,
            report=report_path,
        )

        assert _sign_real(args, [pdf]) == 1
        assert captured["embed_ltv"] is None
        report = __import__("json").loads(report_path.read_text(encoding="utf-8"))
        entry = report["files"][0]
        assert report["all_successful"] is False
        assert report["failed"] == 1
        assert entry["success"] is False
        assert entry["output_path"] is None
        assert entry["error"] == "TSA failed"
        assert entry["error_code"] == "tsa_failed"
        assert entry["warnings"] == ["Signature timestamp (TSA) failed"]

    def test_real_sign_invalid_tsa_override_fails_before_signing(self, tmp_path, monkeypatch):
        from pdfsigner.cli.sign import _sign_real

        pdf = _make_pdf(tmp_path / "bad-tsa.pdf")
        calls: list[str] = []

        def failing_lta(*args, **kwargs):
            raise ValueError("TSA URL host is not allowed")

        def result_factory(_kwargs):
            calls.append("sign")
            raise AssertionError("signing must not start with an invalid TSA override")

        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: self._settings())
        self._patch_real_sign_dependencies(
            monkeypatch,
            result_factory=result_factory,
            lta_factory=failing_lta,
        )
        args = SimpleNamespace(
            cert=None,
            page=None,
            visible=False,
            qr_code=None,
            tsa_url="ftp://bad.example/tsr",
            reason=None,
            location=None,
            contact=None,
            overwrite=False,
            field=None,
            scan_phi=False,
        )

        assert _sign_real(args, [pdf]) == 1
        assert calls == []

    def test_dry_run_forwards_parity_options_and_writes_report(self, tmp_path, monkeypatch):
        from pdfsigner.cli.sign import _sign_dry_run
        from pdfsigner.core.mock import MockBatchManager
        from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference

        pdf = _make_pdf(tmp_path / "dry.pdf")
        out_dir = tmp_path / "out"
        report_path = tmp_path / "dry-report.json"
        captured: dict[str, object] = {}
        original_sign_batch = MockBatchManager.sign_batch

        def spy_sign_batch(self, **kwargs):
            captured.update(kwargs)
            return original_sign_batch(self, **kwargs)

        monkeypatch.setattr(MockBatchManager, "sign_batch", spy_sign_batch)
        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: self._settings())
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr("pdfsigner.core.mock.mock_batch.time.sleep", lambda _s: None)
        args = SimpleNamespace(
            page="all",
            visible=None,
            qr_code=None,
            template="minimal",
            position="bottom_left",
            output_dir=out_dir,
            report=report_path,
            no_ltv=True,
            overwrite=False,
            field=None,
        )

        assert _sign_dry_run(args, [pdf]) == 0
        appearance = captured["appearance"]
        assert appearance.page == "all"
        assert appearance.template == "minimal"
        assert appearance.position_preference is PositionPreference.BOTTOM_LEFT
        assert captured["template_override"] == "minimal"
        assert captured["output_dir"] == out_dir
        assert captured["embed_ltv"] is False
        assert captured["page"] == "all"
        output = out_dir / "dry_signed.pdf"
        assert output.exists()
        assert not (tmp_path / "dry_signed.pdf").exists()

        report = __import__("json").loads(report_path.read_text(encoding="utf-8"))
        assert report["dry_run"] is True
        assert report["all_successful"] is True
        entry = report["files"][0]
        assert entry["output_path"] == str(output)
        assert entry["success"] is True
        assert entry["verification"] is None
        assert entry["verification_skipped_reason"] == "dry_run"
        assert "Verification skipped: dry-run mode" in entry["warnings"]

    def test_report_path_cannot_overwrite_input_pdf(self, tmp_path, monkeypatch):
        from pdfsigner.cli.sign import _sign_real

        pdf = _make_pdf(tmp_path / "report-input.pdf")
        original = pdf.read_bytes()

        def forbidden_nss():
            raise AssertionError("input/report collision must fail before token access")

        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", forbidden_nss)
        args = SimpleNamespace(
            cert=None,
            page=None,
            visible=False,
            qr_code=None,
            reason=None,
            location=None,
            contact=None,
            overwrite=False,
            field=None,
            scan_phi=False,
            report=pdf,
        )

        assert _sign_real(args, [pdf]) == 1
        assert pdf.read_bytes() == original
        assert not pdf.read_bytes().startswith(b"{")

    def test_report_path_cannot_overwrite_generated_output(self, tmp_path, monkeypatch):
        from pdfsigner.cli.sign import _sign_real

        pdf = _make_pdf(tmp_path / "report-output.pdf")
        original = pdf.read_bytes()
        out_dir = tmp_path / "out"
        output_path = out_dir / "report-output_signed.pdf"
        signed_bytes = b"%PDF-1.4 signed output bytes"

        def result_factory(_kwargs):
            out_dir.mkdir(parents=True, exist_ok=True)
            output_path.write_bytes(signed_bytes)
            return BatchResult(
                total=1,
                successful=1,
                failed=0,
                results=[
                    SigningResult(
                        success=True,
                        input_path=pdf,
                        output_path=output_path,
                    )
                ],
            )

        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: self._settings())
        self._patch_real_sign_dependencies(
            monkeypatch,
            result_factory=result_factory,
            lta_factory=lambda *args, **kwargs: None,
        )
        args = SimpleNamespace(
            cert=None,
            page=None,
            visible=False,
            qr_code=None,
            reason=None,
            location=None,
            contact=None,
            overwrite=False,
            field=None,
            scan_phi=False,
            output_dir=out_dir,
            report=output_path,
        )

        assert _sign_real(args, [pdf]) == 1
        assert output_path.read_bytes() == signed_bytes
        assert pdf.read_bytes() == original

    def test_real_sign_invalid_tsa_fails_before_token_and_pin(self, tmp_path, monkeypatch):
        from pdfsigner.cli.sign import _sign_real

        pdf = _make_pdf(tmp_path / "early-tsa.pdf")

        def forbidden_token():
            raise AssertionError("invalid --tsa-url must fail before token/PIN")

        def forbidden_pin():
            raise AssertionError("invalid --tsa-url must fail before token/PIN")

        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", forbidden_token)
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", forbidden_pin)
        args = SimpleNamespace(
            cert=None,
            page=None,
            visible=False,
            qr_code=None,
            tsa_url="ftp://bad.example/tsr",
            reason=None,
            location=None,
            contact=None,
            overwrite=False,
            field=None,
            scan_phi=False,
        )

        assert _sign_real(args, [pdf]) == 1

    def test_dry_run_invalid_tsa_is_rejected(self, tmp_path, monkeypatch):
        from pdfsigner.cli.sign import _sign_dry_run

        pdf = _make_pdf(tmp_path / "dry-bad-tsa.pdf")

        def forbidden_pin():
            raise AssertionError("invalid --tsa-url must fail before prompt")

        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", forbidden_pin)
        args = SimpleNamespace(
            page=None,
            visible=False,
            qr_code=None,
            tsa_url="https://user:secret@tsa.example.test/tsr",
            overwrite=False,
            field=None,
        )

        assert _sign_dry_run(args, [pdf]) == 1
        assert not (tmp_path / "dry-bad-tsa_signed.pdf").exists()


def test_spanish_skip_status_has_no_double_prefix_or_duplicate(capsys):
    from pdfsigner import i18n
    from pdfsigner.cli.sign import _print_result_verification, _print_result_warnings
    from pdfsigner.core.validator.post_sign import SignedOutputVerification
    from pdfsigner.core.validator.validator_types import PAdESLevel, SignatureStatus

    previous = i18n._current_translation
    try:
        i18n.set_language("es")
        item = SigningResult(
            success=True,
            input_path=Path("secret.pdf"),
            output_path=Path("secret_signed.pdf"),
            warnings=["Verificación omitida: PDF cifrado"],
            verification=SignedOutputVerification(
                checked=False,
                signature_field="Signature1",
                valid=False,
                trusted=False,
                pades_level=PAdESLevel.UNKNOWN,
                status=SignatureStatus.UNKNOWN,
                reasons=("Verificación omitida: PDF cifrado",),
                error="encrypted_pdf",
            ),
            verification_skipped_reason="encrypted_pdf",
        )
        batch = BatchResult(total=1, successful=1, failed=0, results=[item])

        _print_result_verification(batch)
        _print_result_warnings(batch)
        out = capsys.readouterr().out

        assert out.count("Verificación omitida: PDF cifrado") == 1
        assert "Verificación omitida: Verificación omitida" not in out
        assert "Verification skipped" not in out
        assert "secret_signed.pdf" in out
    finally:
        i18n._current_translation = previous


class TestCLIAutoFieldPlan:
    @staticmethod
    def _settings(**overrides):
        values = {
            "output_suffix": "_signed",
            "output_overwrite": False,
            "dry_run": False,
            "default_visible": True,
            "default_page": "last",
            "signature_width_mm": 50,
            "signature_height_mm": 20,
            "signature_image_path": None,
            "qr_enabled": False,
            "qr_position": "left",
            "signature_template": "",
            "signature_position": "bottom_right",
            "tsa_url": "",
            "archive_ts_tsa_urls": [],
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    @staticmethod
    def _args(**overrides):
        values = {
            "cert": None,
            "page": "last",
            "visible": False,
            "qr_code": False,
            "reason": None,
            "location": None,
            "contact": None,
            "overwrite": False,
            "field": "auto",
            "scan_phi": False,
            "skip_blocked": False,
            "output_dir": None,
            "report": None,
        }
        values.update(overrides)
        return SimpleNamespace(**values)

    @staticmethod
    def _patch_token(monkeypatch, captured, *, skip_blocked=False):
        class FakeHandler:
            def initialize(self):
                pass

            def connect_token(self):
                pass

            def get_available_tokens(self):
                return ["Token"]

            def authenticate(self, pin):
                self.pin = pin

            def close(self):
                pass

        class FakeSelector:
            def __init__(self, handler):
                pass

            def get_valid_certificates(self):
                return [
                    SimpleNamespace(
                        display_name="Signer",
                        days_until_expiry=100,
                        is_expiring_soon=False,
                        info=SimpleNamespace(pkcs11_id=b"cert-id"),
                    )
                ]

        class FakeBatchManager:
            def __init__(self, handler, lta_handler):
                pass

            def sign_plan(self, plan, auth, progress_callback, *, overwrite=None):
                captured["plan"] = plan
                captured["auth"] = dict(auth)
                captured["overwrite"] = overwrite
                skipped = sum(1 for entry in plan.entries if entry.status != "ready")
                skipped_files = [
                    (entry.input_path, "; ".join(entry.blockers))
                    for entry in plan.entries
                    if entry.status != "ready"
                ]
                return BatchResult(
                    total=len(plan.entries),
                    successful=len(plan.entries) - skipped,
                    failed=0,
                    skipped=skipped,
                    skipped_files=skipped_files,
                    results=[],
                )

            def sign_batch(self, **kwargs):
                raise AssertionError("auto mode must execute BatchManager.sign_plan")

        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", FakeHandler)
        monkeypatch.setattr("pdfsigner.cli.sign.CertificateSelector", FakeSelector)
        monkeypatch.setattr("pdfsigner.cli.sign.BatchManager", FakeBatchManager)
        monkeypatch.setattr("pdfsigner.cli.sign.create_lta_handler_from_settings", lambda: None)
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr(
            "pdfsigner.cli.sign.collect_pdf_passwords",
            lambda files, **kwargs: ({}, {}),
        )
        monkeypatch.setattr(
            "pdfsigner.cli.sign.get_settings",
            lambda: TestCLIAutoFieldPlan._settings(),
        )

    def test_parser_accepts_auto_field_and_skip_blocked(self, monkeypatch):
        captured: dict[str, object] = {}

        def fake_cmd_sign(args):
            captured.update(vars(args))
            return 0

        monkeypatch.setattr("pdfsigner.main.cmd_sign", fake_cmd_sign)
        with patch.object(
            sys,
            "argv",
            ["pdfsigner", "sign", "doc.pdf", "--field", "auto", "--skip-blocked"],
        ):
            assert main() == 0
        assert captured["field"] == "auto"
        assert captured["skip_blocked"] is True

    def test_skip_blocked_without_auto_is_rejected_with_clear_message(
        self, tmp_path, monkeypatch, capsys
    ):
        pdf = create_pdf_with_fields(
            tmp_path / "plain.pdf",
            [{"name": "Sig1", "page": 0, "rect": (50, 50, 200, 100)}],
        )

        def fail_token(*args, **kwargs):
            raise AssertionError("invalid option combination must not touch the token")

        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", fail_token)
        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: self._settings())

        result = _sign_real(
            self._args(field="Sig1", skip_blocked=True),
            [pdf],
        )

        assert result == 1
        out = capsys.readouterr().out
        assert "--skip-blocked" in out
        assert "--field auto" in out
        assert not (tmp_path / "plain_signed.pdf").exists()

    @pytest.mark.parametrize("failure", ["empty_token", "exception"])
    def test_auto_passwords_cleared_on_early_return_and_exception(
        self, tmp_path, monkeypatch, failure
    ):
        pdf = create_pdf_with_fields(
            tmp_path / f"secret_{failure}.pdf",
            [{"name": "Sig1", "page": 0, "rect": (50, 50, 200, 100)}],
        )

        class SpyPasswords(dict):
            def __init__(self, *args, **kwargs):
                super().__init__(*args, **kwargs)
                self.cleared = False

            def clear(self):
                self.cleared = True
                super().clear()

        spy = SpyPasswords({pdf.resolve(): "pdf-secret"})

        class FakeHandler:
            def __init__(self, *args, **kwargs):
                pass

            def initialize(self):
                if failure == "exception":
                    raise RuntimeError("token failure")

            def get_available_tokens(self):
                return []

            def close(self):
                pass

        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", FakeHandler)
        monkeypatch.setattr(
            "pdfsigner.cli.sign.collect_pdf_passwords",
            lambda files, **kwargs: (spy, {}),
        )
        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: self._settings())
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")

        if failure == "exception":
            with pytest.raises(RuntimeError, match="token failure"):
                _sign_real(self._args(), [pdf])
        else:
            assert _sign_real(self._args(), [pdf]) == 1

        assert spy.cleared is True
        assert dict(spy) == {}

    def test_auto_field_single_usable_resolves_and_signs_via_plan(
        self, tmp_path, monkeypatch, capsys
    ):
        pdf = create_pdf_with_fields(
            tmp_path / "single.pdf",
            [
                {"name": "Sig1", "page": 0, "rect": (50, 50, 200, 100)},
                {"name": "Locked", "page": 0, "rect": (50, 200, 200, 250), "readonly": True},
            ],
        )
        captured: dict[str, object] = {}
        self._patch_token(monkeypatch, captured)

        result = _sign_real(self._args(), [pdf])

        assert result == 0, capsys.readouterr().out
        plan = captured["plan"]
        assert len(plan.entries) == 1
        assert plan.entries[0].status == "ready"
        assert plan.entries[0].target == "field"
        assert plan.entries[0].field_name == "Sig1"
        assert plan.defaults.cert_id == b"cert-id"
        out = capsys.readouterr().out
        assert "Signing plan:" in out
        assert "Sig1" in out
        assert "single.pdf" in out

    def test_auto_field_multiple_usable_aborts_before_token_and_signing(
        self, tmp_path, monkeypatch, capsys
    ):
        pdf = create_pdf_with_fields(
            tmp_path / "ambiguous.pdf",
            [
                {"name": "S1", "page": 0, "rect": (50, 50, 200, 100)},
                {"name": "S2", "page": 0, "rect": (50, 200, 200, 250)},
            ],
        )

        def fail_token(*args, **kwargs):
            raise AssertionError("ambiguous plan must not touch the token")

        monkeypatch.setattr("pdfsigner.cli.sign.NSSHandler", fail_token)
        monkeypatch.setattr(
            "pdfsigner.cli.sign.collect_pdf_passwords",
            lambda files, **kwargs: ({}, {}),
        )
        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: self._settings())

        result = _sign_real(self._args(), [pdf])

        assert result == 1
        out = capsys.readouterr().out
        assert "ambiguous.pdf" in out
        assert "S1" in out
        assert "S2" in out
        assert "multiple usable signature fields" in out.lower()
        assert not (tmp_path / "ambiguous_signed.pdf").exists()

    def test_auto_field_blocked_aborts_and_skip_blocked_reports_skipped_with_report(
        self, tmp_path, monkeypatch, capsys
    ):
        ready = create_pdf_with_fields(
            tmp_path / "ready.pdf",
            [{"name": "Sig1", "page": 0, "rect": (50, 50, 200, 100)}],
        )
        blocked = create_pdf_with_fields(
            tmp_path / "blocked.pdf",
            [{"name": "Used", "page": 0, "rect": (50, 50, 200, 100), "signed": True}],
        )
        report_path = tmp_path / "report.json"
        captured: dict[str, object] = {}
        self._patch_token(monkeypatch, captured)
        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: self._settings())

        assert _sign_real(self._args(), [ready, blocked]) == 1
        aborted_out = capsys.readouterr().out
        assert "blocked.pdf" in aborted_out
        assert "blocked" in aborted_out.lower()
        assert captured == {}

        result = _sign_real(
            self._args(skip_blocked=True, report=report_path),
            [ready, blocked],
        )

        assert result == 0, capsys.readouterr().out
        plan = captured["plan"]
        assert [entry.status for entry in plan.entries] == ["ready", "skipped"]
        assert plan.entries[0].field_name == "Sig1"
        assert plan.entries[1].blockers
        out = capsys.readouterr().out
        assert "skipped" in out.lower()
        report = __import__("json").loads(report_path.read_text(encoding="utf-8"))
        assert report["failed"] == 0
        assert report["skipped"] == 1
        assert [item["status"] for item in report["plan"]] == ["ready", "skipped"]
        assert report["plan"][1]["reasons"]
        assert "Used" in " ".join(report["plan"][1]["reasons"])

    def test_dry_run_auto_field_accepts_plan_and_writes_report(self, tmp_path, monkeypatch, capsys):
        from pdfsigner.core.mock import MockBatchManager

        pdf = create_pdf_with_fields(
            tmp_path / "dry_auto.pdf",
            [{"name": "Sig1", "page": 0, "rect": (50, 50, 200, 100)}],
        )
        report_path = tmp_path / "dry-report.json"
        monkeypatch.setattr("pdfsigner.cli.sign.get_pin_from_user", lambda: "1234")
        monkeypatch.setattr("pdfsigner.core.mock.mock_batch.time.sleep", lambda _s: None)
        monkeypatch.setattr("pdfsigner.cli.sign.get_settings", lambda: self._settings())
        monkeypatch.setattr(
            "pdfsigner.core.mock.mock_batch._output_naming_settings",
            lambda: ("_signed", False),
        )
        original_init = MockBatchManager.__init__

        def fast_init(self, *args, **kwargs):
            original_init(self, *args, **kwargs)
            self.delay = 0.0

        monkeypatch.setattr(MockBatchManager, "__init__", fast_init)
        args = self._args(report=report_path, dry_run=True)
        result = _sign_dry_run(args, [pdf])

        assert result == 0, capsys.readouterr().out
        assert (tmp_path / "dry_auto_signed.pdf").exists()
        out = capsys.readouterr().out
        assert "Signing plan:" in out
        assert "Sig1" in out
        report = __import__("json").loads(report_path.read_text(encoding="utf-8"))
        assert report["dry_run"] is True
        assert report["plan"][0]["status"] == "ready"
        assert report["plan"][0]["field_name"] == "Sig1"

    def test_auto_field_real_signing_preserves_explicit_field_behavior(
        self, tmp_path, monkeypatch, capsys
    ):
        from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
        from tests.unit.test_cli import TestSignCommandFieldOption

        p12_path, password = create_basic_pkcs12(tmp_path / "signer.p12")
        signer = create_pkcs12_signer(p12_path, password)
        TestSignCommandFieldOption()._patch_real_sign_dependencies(monkeypatch, tmp_path, signer)
        pdf = create_pdf_with_fields(
            tmp_path / "auto_real.pdf",
            [{"name": "SigAuto", "page": 0, "rect": (72, 72, 272, 132)}],
        )
        result = _sign_real(self._args(), [pdf])
        assert result == 0, capsys.readouterr().out
        output = tmp_path / "auto_real_signed.pdf"
        assert output.exists()
        fields = list_signature_fields(output)
        assert [field.name for field in fields] == ["SigAuto"]
        assert fields[0].is_signed is True
