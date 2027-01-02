"""
test_windows_portability.py - Regression tests for Windows portability fixes.

These tests verify that Windows uses platform-appropriate locations/tools while
Linux and macOS keep their existing behavior exactly.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path, PureWindowsPath
from unittest.mock import patch

import pytest


@pytest.fixture(autouse=True)
def _reset_platform_cache():
    """Clear cached platform detection before and after each test."""
    from pdfsigner.core.platform.detector import get_platform

    get_platform.cache_clear()
    yield
    get_platform.cache_clear()


def _set_platform(monkeypatch: pytest.MonkeyPatch, value: str) -> None:
    from pdfsigner.core.platform.detector import get_platform

    monkeypatch.setattr(sys, "platform", value)
    get_platform.cache_clear()


class TestAppPathHelpers:
    """Compatibility path helpers keep POSIX legacy paths and map Windows dirs."""

    def test_app_config_dir_linux_ignores_xdg_config_home(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        from pdfsigner.core.platform.paths import get_app_config_dir

        _set_platform(monkeypatch, "linux")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path / "custom-xdg"))

        assert get_app_config_dir() == tmp_path / ".config" / "pdfsigner"

    def test_app_config_dir_macos_keeps_legacy_config_dir(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        from pdfsigner.core.platform.paths import get_app_config_dir

        _set_platform(monkeypatch, "darwin")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

        assert get_app_config_dir() == tmp_path / ".config" / "pdfsigner"

    def test_app_config_dir_windows_uses_appdata(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.paths import get_app_config_dir

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))

        assert get_app_config_dir() == tmp_path / "Roaming" / "pdfsigner"

    def test_app_config_dir_windows_legacy_fallback(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.paths import get_app_config_dir

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
        legacy = tmp_path / ".config" / "pdfsigner"
        legacy.mkdir(parents=True)

        assert get_app_config_dir() == legacy

    def test_app_data_dir_linux_keeps_legacy_data_dir(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.paths import get_app_data_dir

        _set_platform(monkeypatch, "linux")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

        assert get_app_data_dir() == tmp_path / ".local" / "share" / "pdfsigner"

    def test_app_data_dir_macos_keeps_legacy_data_dir(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.paths import get_app_data_dir

        _set_platform(monkeypatch, "darwin")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

        assert get_app_data_dir() == tmp_path / ".local" / "share" / "pdfsigner"

    def test_app_data_dir_windows_uses_localappdata(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.paths import get_app_data_dir

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))

        assert get_app_data_dir() == tmp_path / "Local" / "pdfsigner"

    def test_derived_data_dirs(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.paths import (
            get_app_data_dir,
            get_audit_dir,
            get_backup_dir,
            get_log_dir,
            get_reports_dir,
        )

        _set_platform(monkeypatch, "linux")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        base = get_app_data_dir()

        assert get_audit_dir() == base / "audit"
        assert get_log_dir() == base / "logs"
        assert get_backup_dir() == base / "backups"
        assert get_reports_dir() == base / "reports"


class TestNSSPathResolver:
    """NSS path resolution must agree across components on every platform."""

    def test_posix_default_is_legacy_nss(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.paths import resolve_nss_db_path

        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))

        for platform in ("linux", "darwin"):
            _set_platform(monkeypatch, platform)
            assert resolve_nss_db_path() == tmp_path / ".nss"

    def test_windows_prefers_initialized_canonical_dir(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.paths import resolve_nss_db_path

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))

        canonical = tmp_path / "Roaming" / "pdfsigner" / "nssdb"
        legacy = tmp_path / ".nss"
        for directory in (canonical, legacy):
            directory.mkdir(parents=True)
            (directory / "cert9.db").touch()
            (directory / "key4.db").touch()

        assert resolve_nss_db_path() == canonical

    def test_windows_falls_back_to_initialized_legacy_dir(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        from pdfsigner.core.platform.paths import resolve_nss_db_path

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))

        legacy = tmp_path / ".nss"
        legacy.mkdir(parents=True)
        (legacy / "cert9.db").touch()
        (legacy / "key4.db").touch()

        assert resolve_nss_db_path() == legacy

    def test_windows_defaults_to_canonical_dir_when_none_exists(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        from pdfsigner.core.platform.paths import resolve_nss_db_path

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))

        assert resolve_nss_db_path() == tmp_path / "Roaming" / "pdfsigner" / "nssdb"

    def test_explicit_path_is_respected(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.paths import resolve_nss_db_path

        _set_platform(monkeypatch, "win32")
        explicit = tmp_path / "custom-nss"
        assert resolve_nss_db_path(explicit) == explicit

    def test_windows_nss_setup_and_checker_agree(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.paths import get_nss_db_path
        from pdfsigner.core.setup import NSSChecker, NSSSetup

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))

        expected = get_nss_db_path()
        assert NSSChecker().nss_path == expected
        assert NSSSetup().nss_path == expected


class TestImportOrder:
    """Importing config/platform modules must not trigger circular imports."""

    def test_settings_and_platform_import_cleanly(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        code = (
            "import pdfsigner.config.settings\n"
            "import pdfsigner.core.platform\n"
            "import pdfsigner.core.setup\n"
            "print('OK')\n"
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = str(repo_root / "src") + os.pathsep + env.get("PYTHONPATH", "")
        result = subprocess.run(  # noqa: S603
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )

        assert result.returncode == 0, result.stderr
        assert "OK" in result.stdout

    def test_api_config_import_has_no_eager_app_side_effects(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        code = (
            "import sys\n"
            "sys.modules['magic'] = None\n"
            "from pdfsigner.api.config import APISettings\n"
            "print('OK')\n"
        )
        env = os.environ.copy()
        env.pop("PDFSIGNER_API_JWT_SECRET_KEY", None)
        env["PYTHONPATH"] = str(repo_root / "src") + os.pathsep + env.get("PYTHONPATH", "")
        result = subprocess.run(  # noqa: S603
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )

        assert result.returncode == 0, result.stderr
        assert "OK" in result.stdout


class TestConfigFileResolver:
    """Config resolution keeps explicit overrides and Windows legacy fallback."""

    def test_env_override_wins(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.config.settings_paths import resolve_config_file_path

        custom = tmp_path / "custom.toml"
        monkeypatch.setenv("PDFSIGNER_CONFIG_PATH", str(custom))

        assert resolve_config_file_path(tmp_path / "default.toml") == custom

    def test_existing_default_path_used(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.config.settings_paths import resolve_config_file_path

        default = tmp_path / "default.toml"
        default.write_text("theme = 'dark'\n", encoding="utf-8")

        assert resolve_config_file_path(default) == default

    def test_windows_falls_back_to_legacy_config(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.config.settings_paths import resolve_config_file_path

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))
        monkeypatch.delenv("PDFSIGNER_CONFIG_PATH", raising=False)

        legacy = tmp_path / ".config" / "pdfsigner" / "config.toml"
        legacy.parent.mkdir(parents=True)
        legacy.write_text("theme = 'dark'\n", encoding="utf-8")
        default = tmp_path / "Roaming" / "pdfsigner" / "config.toml"

        assert resolve_config_file_path(default) == legacy


class TestCertutilDiscovery:
    """certutil lookup must not pick Windows System32 certutil.exe."""

    def test_linux_uses_path_lookup(self, monkeypatch) -> None:
        from pdfsigner.core.platform.tools import find_certutil

        _set_platform(monkeypatch, "linux")
        with patch("shutil.which", return_value="/usr/bin/certutil"):
            assert find_certutil() == "/usr/bin/certutil"

    def test_env_override(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.tools import find_certutil

        _set_platform(monkeypatch, "linux")
        custom = tmp_path / "certutil"
        custom.write_text("#!/bin/sh\n", encoding="utf-8")
        monkeypatch.setenv("PDFSIGNER_CERTUTIL_PATH", str(custom))

        assert find_certutil() == str(custom)

    def test_windows_ignores_system32_certutil(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform import tools

        _set_platform(monkeypatch, "win32")
        monkeypatch.setenv("SYSTEMROOT", "C:\\Windows")
        monkeypatch.setenv("PROGRAMFILES", str(tmp_path / "Program Files"))
        monkeypatch.delenv("PROGRAMFILES(X86)", raising=False)
        monkeypatch.delenv("LOCALAPPDATA", raising=False)

        nss_certutil = tmp_path / "Program Files" / "NSS" / "bin" / "certutil.exe"
        nss_certutil.parent.mkdir(parents=True)
        nss_certutil.write_text("", encoding="utf-8")
        monkeypatch.setattr(tools, "is_nss_certutil", lambda path: True)

        with patch("shutil.which", return_value="C:\\Windows\\System32\\certutil.exe"):
            assert tools.find_certutil() == str(nss_certutil)

    def test_windows_returns_none_without_nss_tools(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform import tools

        _set_platform(monkeypatch, "win32")
        monkeypatch.setenv("SYSTEMROOT", "C:\\Windows")
        monkeypatch.setenv("PROGRAMFILES", str(tmp_path / "Program Files"))
        monkeypatch.delenv("PROGRAMFILES(X86)", raising=False)
        monkeypatch.delenv("LOCALAPPDATA", raising=False)

        with patch("shutil.which", return_value="C:\\Windows\\System32\\certutil.exe"):
            assert tools.find_certutil() is None

    def test_macos_homebrew_fallback(self, monkeypatch) -> None:
        from pdfsigner.core.platform import tools

        _set_platform(monkeypatch, "darwin")
        homebrew = "/opt/homebrew/opt/nss/bin/certutil"
        with (
            patch("shutil.which", return_value=None),
            patch.object(
                Path,
                "is_file",
                lambda self: str(self).replace("\\", "/") == homebrew,
            ),
        ):
            assert tools.find_certutil() == homebrew

    def test_is_nss_certutil_accepts_nss_help_and_rejects_builtin(self) -> None:
        import subprocess as sp

        from pdfsigner.core.platform.tools import is_nss_certutil

        nss_help = sp.CompletedProcess(
            args=["certutil", "-H"],
            returncode=0,
            stdout="-N --empty-password  Make a new database\ncertutil -H <command>\n",
            stderr="",
        )
        with patch("subprocess.run", return_value=nss_help):
            assert is_nss_certutil("C:/NSS/bin/certutil.exe") is True

        windows_help = sp.CompletedProcess(
            args=["certutil", "-H"],
            returncode=1,
            stdout="CertUtil: -H command FAILED: The parameter is incorrect.\n",
            stderr="",
        )
        with patch("subprocess.run", return_value=windows_help):
            assert is_nss_certutil("C:/Windows/System32/certutil.exe") is False

        with patch("subprocess.run", side_effect=OSError("not found")):
            assert is_nss_certutil("missing.exe") is False

    def test_windows_ignores_system32_env_override(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform import tools

        _set_platform(monkeypatch, "win32")
        system_certutil = Path(tmp_path / "System32" / "certutil.exe")
        system_certutil.parent.mkdir(parents=True)
        system_certutil.write_text("", encoding="utf-8")
        monkeypatch.setenv("SYSTEMROOT", str(tmp_path))
        monkeypatch.setenv("PDFSIGNER_CERTUTIL_PATH", str(system_certutil))
        monkeypatch.setenv("PROGRAMFILES", str(tmp_path / "Program Files"))
        monkeypatch.delenv("PROGRAMFILES(X86)", raising=False)
        monkeypatch.delenv("LOCALAPPDATA", raising=False)

        with (
            patch("shutil.which", return_value=None),
            patch.object(tools, "is_nss_certutil", lambda path: False),
        ):
            assert tools.find_certutil() is None

    def test_windows_and_macos_install_instructions(self, monkeypatch) -> None:
        from pdfsigner.core.setup import NSSChecker

        _set_platform(monkeypatch, "win32")
        windows = NSSChecker().get_install_instructions()
        assert "PDFSIGNER_CERTUTIL_PATH" in windows
        assert "certutil" in windows.lower()

        _set_platform(monkeypatch, "darwin")
        macos = NSSChecker().get_install_instructions()
        assert "brew install nss" in macos
        assert "/opt/homebrew/opt/nss/bin" in macos

    def test_sql_uri_uses_forward_slashes(self) -> None:
        from pdfsigner.core.setup.nss_setup import build_nss_db_uri

        # Build a Windows-style path without needing Windows to run the test.
        pure = PureWindowsPath("C:\\Users\\John Doe\\AppData\\Roaming\\pdfsigner\\nssdb")
        assert build_nss_db_uri(pure) == ("sql:C:/Users/John Doe/AppData/Roaming/pdfsigner/nssdb")
        assert build_nss_db_uri(Path("/var/lib/nss")) == "sql:/var/lib/nss"


class TestSecurePermissions:
    """Secure chmod helper applies POSIX modes and is a no-op on Windows."""

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits")
    def test_posix_sets_mode(self, tmp_path: Path) -> None:
        from pdfsigner.core.platform.permissions import set_secure_permissions

        secret = tmp_path / "secret.txt"
        secret.write_text("x", encoding="utf-8")

        set_secure_permissions(secret, 0o600)

        assert secret.stat().st_mode & 0o777 == 0o600

    def test_windows_skips_chmod(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.platform.permissions import set_secure_permissions

        _set_platform(monkeypatch, "win32")
        secret = tmp_path / "secret.txt"
        secret.write_text("x", encoding="utf-8")

        with patch("os.chmod") as mock_chmod:
            set_secure_permissions(secret, 0o600)

        mock_chmod.assert_not_called()

    def test_settings_store_does_not_chmod_on_windows(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.gui import settings_store

        _set_platform(monkeypatch, "win32")
        config_path = tmp_path / "config.toml"

        with patch("os.chmod") as mock_chmod:
            settings_store.update_config_file({"theme": "dark"}, config_path)

        assert "theme" in config_path.read_text(encoding="utf-8")
        mock_chmod.assert_not_called()

    def test_settings_store_default_path_follows_settings_module(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        from pdfsigner.config import settings as settings_module
        from pdfsigner.gui import settings_store

        monkeypatch.delenv("PDFSIGNER_CONFIG_PATH", raising=False)
        config_path = tmp_path / "config.toml"
        monkeypatch.setattr(settings_module, "TOML_CONFIG_PATH", config_path)

        settings_store.update_config_file({"theme": "dark"})

        assert "theme" in config_path.read_text(encoding="utf-8")

    def test_audit_integrity_secret_skips_chmod_on_windows(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        from pdfsigner.core.audit.audit_integrity import AuditIntegrityManager

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))

        with patch("os.chmod") as mock_chmod:
            secret = AuditIntegrityManager()._secret_key

        assert len(secret) == 32
        assert (tmp_path / "Roaming" / "pdfsigner" / ".audit_hmac_key").is_file()
        mock_chmod.assert_not_called()

    def test_validate_nss_path_expands_user(self) -> None:
        from pdfsigner.config.settings_validators import validate_nss_path

        expanded = validate_nss_path(Path("~/.nss"))

        assert expanded == Path.home() / ".nss"


class TestApiPortability:
    """API temp dir and python-magic handling work without POSIX/Windows odds."""

    def test_api_default_temp_dir_uses_tempfile_gettempdir(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        import tempfile

        from pdfsigner.api.config import APISettings

        monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
        monkeypatch.setenv(
            "PDFSIGNER_API_JWT_SECRET_KEY",
            "valid-test-secret-key-for-unit-tests-12345",
        )

        settings = APISettings()

        assert settings.temp_dir == tmp_path / "pdfsigner-api"

    def test_api_temp_dir_skips_chmod_on_windows(self, monkeypatch, tmp_path: Path) -> None:
        import tempfile

        from pdfsigner.api.config import APISettings

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(tempfile, "gettempdir", lambda: str(tmp_path))
        monkeypatch.setenv(
            "PDFSIGNER_API_JWT_SECRET_KEY",
            "valid-test-secret-key-for-unit-tests-12345",
        )
        with patch("os.chmod") as mock_chmod:
            settings = APISettings()

        assert settings.temp_dir == tmp_path / "pdfsigner-api"
        mock_chmod.assert_not_called()

    def test_validate_pdf_rejects_mime_mismatch(self, monkeypatch) -> None:
        import types

        from pdfsigner.api.services.signing_service import SigningService

        _set_platform(monkeypatch, "linux")
        fake_magic = types.ModuleType("magic")
        fake_magic.from_buffer = lambda content, mime=True: "text/html"  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "magic", fake_magic)
        content = b"%PDF-1.4\n" + b" " * 200

        with pytest.raises(ValueError, match="MIME type"):
            SigningService.validate_pdf_file(content, "spoofed.pdf")

    def test_validate_pdf_skips_libmagic_probe_on_windows(self, monkeypatch) -> None:
        import builtins

        from pdfsigner.api.services.signing_service import SigningService

        _set_platform(monkeypatch, "win32")
        attempted_imports: list[str] = []
        real_import = builtins.__import__

        def guard_import(name, *args, **kwargs):
            if name == "magic":
                attempted_imports.append(name)
                raise AssertionError("python-magic must not be imported on Windows")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", guard_import)
        content = b"%PDF-1.4\n" + b" " * 200

        SigningService.validate_pdf_file(content, "valid.pdf")

        assert attempted_imports == []

    def test_validate_pdf_falls_back_when_libmagic_load_fails(self, monkeypatch) -> None:
        import builtins

        from pdfsigner.api.services.signing_service import SigningService

        _set_platform(monkeypatch, "linux")
        real_import = builtins.__import__

        def fail_magic_import(name, *args, **kwargs):
            if name == "magic":
                raise OSError("libmagic could not be loaded")
            return real_import(name, *args, **kwargs)

        monkeypatch.setattr(builtins, "__import__", fail_magic_import)
        content = b"%PDF-1.4\n" + b" " * 200

        SigningService.validate_pdf_file(content, "valid.pdf")

    def test_signing_service_works_without_python_magic(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        code = (
            "import sys\n"
            "sys.modules['magic'] = None\n"
            "from pdfsigner.api.services.signing_service import SigningService\n"
            "content = b'%PDF-1.4\\n' + b' ' * 200\n"
            "SigningService.validate_pdf_file(content, 'test.pdf')\n"
            "print('OK')\n"
        )
        env = os.environ.copy()
        env["PYTHONPATH"] = str(repo_root / "src") + os.pathsep + env.get("PYTHONPATH", "")
        result = subprocess.run(  # noqa: S603
            [sys.executable, "-c", code],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )

        assert result.returncode == 0, result.stderr
        assert "OK" in result.stdout


class TestFileHandleCleanup:
    """Temporary uploads are closed before cleanup so Windows can unlink them."""

    def test_save_upload_to_temp_cleans_empty_upload(self, monkeypatch, tmp_path: Path) -> None:
        import asyncio
        import tempfile

        from fastapi import HTTPException

        from pdfsigner.api.routes.validate import save_upload_to_temp

        created: list[Path] = []
        original = tempfile.NamedTemporaryFile

        def fake_named_tempfile(*args, **kwargs):
            handle = original(*args, dir=tmp_path, **kwargs)
            created.append(Path(handle.name))
            return handle

        monkeypatch.setattr(tempfile, "NamedTemporaryFile", fake_named_tempfile)

        class EmptyUpload:
            filename = "empty.pdf"

            async def read(self) -> bytes:
                return b""

        with pytest.raises(HTTPException) as exc_info:
            asyncio.run(save_upload_to_temp(EmptyUpload()))  # type: ignore[arg-type]

        assert exc_info.value.status_code == 400
        assert created
        assert not created[0].exists()

    def test_save_upload_to_temp_returns_file_with_content(
        self, monkeypatch, tmp_path: Path
    ) -> None:
        import asyncio
        import tempfile

        from pdfsigner.api.routes.validate import save_upload_to_temp

        original = tempfile.NamedTemporaryFile
        monkeypatch.setattr(
            tempfile,
            "NamedTemporaryFile",
            lambda *args, **kwargs: original(*args, dir=tmp_path, **kwargs),
        )

        class PdfUpload:
            filename = "doc.pdf"

            async def read(self) -> bytes:
                return b"%PDF-1.4\n"

        path = asyncio.run(save_upload_to_temp(PdfUpload()))  # type: ignore[arg-type]

        assert path.is_file()
        assert path.read_bytes() == b"%PDF-1.4\n"
        path.unlink()


class TestWindowsPackaging:
    """Windows build entry points and asset generation exist and work."""

    def test_windows_build_files_exist(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]

        assert (repo_root / "scripts" / "windows_launcher.py").is_file()
        assert (repo_root / "scripts" / "generate_windows_assets.py").is_file()
        assert (repo_root / "scripts" / "PDFSigner.windows.spec").is_file()
        assert (repo_root / "scripts" / "build-windows.ps1").is_file()
        assert (repo_root / "scripts" / "windows" / "pdfsigner.cmd").is_file()
        assert (repo_root / "scripts" / "windows" / "pdfsigner-api.cmd").is_file()
        workflow = repo_root / ".github" / "workflows" / "build-windows.yml"
        assert workflow.is_file()
        content = workflow.read_text(encoding="utf-8")
        assert "windows-latest" in content
        assert "build-windows.ps1" in content

    def test_windows_build_avoids_pefile_regression_and_heavy_qt(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        script = (repo_root / "scripts" / "build-windows.ps1").read_text(encoding="utf-8")
        spec = (repo_root / "scripts" / "PDFSigner.windows.spec").read_text(encoding="utf-8")

        # pefile 2024.8.26 makes PyInstaller's Windows binary analysis take
        # tens of minutes; unused Qt/WebEngine components must not be bundled.
        assert "pefile!=2024.8.26" in script
        assert "pyside6-webengine" in script
        assert "PySide6.QtWebEngineCore" in spec
        assert "filter_submodules" in spec

    def test_generate_windows_assets_creates_ico_and_version_files(self, tmp_path: Path) -> None:
        from PIL import Image

        repo_root = Path(__file__).resolve().parents[2]
        script = repo_root / "scripts" / "generate_windows_assets.py"
        source = repo_root / "src" / "pdfsigner" / "gui" / "resources" / "icon512.png"

        result = subprocess.run(  # noqa: S603
            [
                sys.executable,
                str(script),
                "--icon-source",
                str(source),
                "--output-dir",
                str(tmp_path),
                "--version",
                "1.2.3",
            ],
            capture_output=True,
            text=True,
            timeout=60,
        )

        assert result.returncode == 0, result.stderr
        ico = tmp_path / "PDFSigner.ico"
        assert ico.is_file()
        with Image.open(ico) as image:
            assert image.format == "ICO"
            sizes = image.info.get("sizes")
            assert sizes is not None
            assert (256, 256) in sizes
        gui_version = (tmp_path / "PDFSigner.version.txt").read_text(encoding="utf-8")
        cli_version = (tmp_path / "PDFSignerCLI.version.txt").read_text(encoding="utf-8")
        assert "VSVersionInfo(" in gui_version
        assert "1, 2, 3, 0" in gui_version
        assert "OriginalFilename', 'PDFSigner.exe'" in gui_version
        assert "OriginalFilename', 'PDFSignerCLI.exe'" in cli_version

    def test_windows_launcher_dispatches_cli_mode(self, monkeypatch) -> None:
        import importlib.util
        import types

        repo_root = Path(__file__).resolve().parents[2]
        launcher_path = repo_root / "scripts" / "windows_launcher.py"
        fake_main = types.ModuleType("pdfsigner.main")
        fake_main.main = lambda: 5  # type: ignore[attr-defined]
        monkeypatch.setitem(sys.modules, "pdfsigner.main", fake_main)
        monkeypatch.setenv("PDFSIGNER_LAUNCH_MODE", "cli")

        spec = importlib.util.spec_from_file_location("windows_launcher_test", launcher_path)
        assert spec is not None and spec.loader is not None
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)

        assert module.main() == 5


class TestWindowsPathConsumers:
    """Representative config/data consumers follow the platform helpers."""

    def test_recent_files_default_path_windows(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.gui import recent_files

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("APPDATA", str(tmp_path / "Roaming"))

        assert recent_files.default_recent_store_path() == (
            tmp_path / "Roaming" / "pdfsigner" / "recent_files.json"
        )

    def test_audit_logger_default_dir_windows(self, monkeypatch, tmp_path: Path) -> None:
        from pdfsigner.core.audit.audit_logger import AuditLogger

        _set_platform(monkeypatch, "win32")
        monkeypatch.setattr(Path, "home", classmethod(lambda cls: tmp_path))
        monkeypatch.setenv("LOCALAPPDATA", str(tmp_path / "Local"))

        logger = AuditLogger(enabled=False)

        assert logger.log_dir == tmp_path / "Local" / "pdfsigner" / "audit"
