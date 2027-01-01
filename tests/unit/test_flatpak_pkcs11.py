"""Tests for PKCS#11 discovery inside Flatpak and NSS fallback filtering."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from pdfsigner.core.token.nss_handler import NSSHandler
from pdfsigner.exceptions import TokenNotFoundError


class TestFlatpakPkcs11Discovery:
    def test_safenet_paths_include_flatpak_host_driver(self) -> None:
        from pdfsigner.core.platform.pkcs11_paths import get_pkcs11_paths_for_vendor

        paths = get_pkcs11_paths_for_vendor("safenet")

        assert Path("/run/host/usr/lib/libeToken.so") in paths
        assert Path("/run/host/usr/lib/pkcs11/libIDPrimePKCS11.so") in paths

    def test_find_pkcs11_lib_skips_nss_system_trust(self) -> None:
        handler = NSSHandler()
        nss_path = "/usr/lib/x86_64-linux-gnu/libnssckbi.so"

        with patch.object(Path, "exists", lambda self: str(self) == nss_path):
            with pytest.raises(TokenNotFoundError, match="No PKCS#11 library found"):
                handler._find_pkcs11_lib()

    def test_preload_host_pcsc_lite_libs_for_flatpak_driver(self) -> None:
        loaded: list[str] = []

        def fake_cdll(path: str, mode: int = 0) -> MagicMock:
            loaded.append(path)
            return MagicMock()

        host_dirs = {
            "/run/host/usr/lib/x86_64-linux-gnu/libpcsclite_real.so.1",
            "/run/host/usr/lib/x86_64-linux-gnu/libpcsclite.so.1",
        }
        with (
            patch.object(Path, "is_file", lambda self: str(self) in host_dirs),
            patch("ctypes.CDLL", side_effect=fake_cdll),
        ):
            NSSHandler._preload_flatpak_pcsc_lite("/run/host/usr/lib/libeToken.so")

        assert loaded == [
            "/run/host/usr/lib/x86_64-linux-gnu/libpcsclite_real.so.1",
            "/run/host/usr/lib/x86_64-linux-gnu/libpcsclite.so.1",
        ]

    def test_preload_skipped_for_host_paths(self) -> None:
        with patch("ctypes.CDLL") as mock_cdll:
            NSSHandler._preload_flatpak_pcsc_lite("/usr/lib/libeToken.so")

        mock_cdll.assert_not_called()
