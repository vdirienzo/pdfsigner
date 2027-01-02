"""Tests for native OS trust store loaders (offline, fully mocked)."""

from __future__ import annotations

import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace

import certifi
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.serialization import pkcs7
from cryptography.x509.oid import NameOID

from pdfsigner.core.platform import trust_sources
from pdfsigner.core.platform.detector import Platform


def _cert(cn: str, *, ca: bool = True) -> x509.Certificate:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Tests"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )
    now = datetime.now(UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _write_bundle(path: Path, *certs: x509.Certificate, extra: bytes = b"") -> Path:
    path.write_bytes(extra + b"\n".join(_pem(cert) for cert in certs) + b"\n")
    return path


def _fingerprints(certs: list[x509.Certificate]) -> set[str]:
    return {cert.fingerprint(hashes.SHA256()).hex() for cert in certs}


class TestWindowsTrustSource:
    def test_enumerates_root_and_ca_decodes_der_and_skips_malformed(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        root = _cert("Windows Root")
        ca = _cert("Windows CA")
        calls: list[str] = []

        def fake_enum(store_name: str):
            calls.append(store_name)
            if store_name == "ROOT":
                return [
                    (_der(root), "x509_asn", True),
                    (b"not-a-certificate", "x509_asn", True),
                    (_der(root), "x509_asn", True),
                    (None, "x509_asn", True),
                ]
            if store_name == "CA":
                return [(_der(ca), "x509_asn", True), (b"", "x509_asn", True)]
            raise AssertionError(f"unexpected store {store_name}")

        monkeypatch.setattr(trust_sources.ssl, "enum_certificates", fake_enum, raising=False)
        certs = trust_sources.load_windows_system_certificates()
        assert calls == ["ROOT", "CA"]
        assert _fingerprints(certs) == _fingerprints([root, ca])
        assert len(certs) == 2

    def test_enumerates_pem_string_entries(self, monkeypatch: pytest.MonkeyPatch):
        root = _cert("PEM Windows Root")
        monkeypatch.setattr(
            trust_sources.ssl,
            "enum_certificates",
            lambda store: [(_pem(root).decode(), "x509_asn", True)],
            raising=False,
        )
        certs = trust_sources.load_windows_system_certificates()
        assert _fingerprints(certs) == _fingerprints([root])

    def test_falls_back_to_existing_paths_when_enumeration_fails(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ):
        fallback = _cert("Bundle Fallback")
        bundle = _write_bundle(tmp_path / "fallback.pem", fallback)
        monkeypatch.setattr(
            trust_sources.ssl,
            "enum_certificates",
            lambda store: (_ for _ in ()).throw(OSError("unavailable")),
            raising=False,
        )
        monkeypatch.setattr(trust_sources, "get_trust_store_paths", lambda: [bundle])
        certs = trust_sources.load_windows_system_certificates()
        assert _fingerprints(certs) == _fingerprints([fallback])

    def test_malformed_enum_and_missing_fallback_returns_empty(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        monkeypatch.setattr(
            trust_sources.ssl,
            "enum_certificates",
            lambda store: [(b"garbage", "x509_asn", True)],
            raising=False,
        )
        monkeypatch.setattr(trust_sources, "get_trust_store_paths", lambda: [])
        assert trust_sources.load_windows_system_certificates() == []

    def test_missing_enum_uses_fallback_paths(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ):
        fallback = _cert("Fallback Only")
        bundle = _write_bundle(tmp_path / "windows.pem", fallback)
        monkeypatch.delattr(trust_sources.ssl, "enum_certificates", raising=False)
        monkeypatch.setattr(trust_sources, "get_trust_store_paths", lambda: [bundle])
        certs = trust_sources.load_windows_system_certificates()
        assert _fingerprints(certs) == _fingerprints([fallback])


class TestWindowsPkcs7Entries:
    def test_decodes_pkcs7_asn_windows_store_entry(self, monkeypatch: pytest.MonkeyPatch):
        root = _cert("Windows PKCS7 Root")
        ca = _cert("Windows PKCS7 CA")
        blob = pkcs7.serialize_certificates([root, ca], serialization.Encoding.DER)
        monkeypatch.setattr(
            trust_sources.ssl,
            "enum_certificates",
            lambda store: [(blob, "pkcs_7_asn", True)] if store == "ROOT" else [],
            raising=False,
        )
        certs = trust_sources.load_windows_system_certificates()
        assert _fingerprints(certs) == _fingerprints([root, ca])

    def test_malformed_pkcs7_entry_is_skipped(self, monkeypatch: pytest.MonkeyPatch):
        valid = _cert("Valid DER Root")
        monkeypatch.setattr(
            trust_sources.ssl,
            "enum_certificates",
            lambda store: [
                (b"not-pkcs7", "pkcs_7_asn", True),
                (_der(valid), "x509_asn", True),
            ],
            raising=False,
        )
        certs = trust_sources.load_windows_system_certificates()
        assert _fingerprints(certs) == _fingerprints([valid])


class TestMacOSTrustSource:
    def test_runs_security_for_system_and_login_keychains_and_skips_malformed(
        self, monkeypatch: pytest.MonkeyPatch
    ):
        system_cert = _cert("Apple Root")
        login_cert = _cert("Login Root")
        calls: list[tuple[list[str], dict[str, object]]] = []

        def fake_run(command, **kwargs):
            calls.append((list(command), kwargs))
            if "System" in " ".join(command):
                stdout = b"garbage\n" + _pem(system_cert) + _pem(system_cert)
            else:
                stdout = b"-----BEGIN CERTIFICATE-----\nbroken\n-----END CERTIFICATE-----\n" + _pem(
                    login_cert
                )
            return SimpleNamespace(returncode=0, stdout=stdout, stderr=b"")

        monkeypatch.setattr(trust_sources.subprocess, "run", fake_run)
        certs = trust_sources.load_macos_system_certificates()
        assert _fingerprints(certs) == _fingerprints([system_cert, login_cert])
        assert len(calls) >= 2
        for command, kwargs in calls:
            assert command[0] == "/usr/bin/security"
            assert "find-certificate" in command
            assert "-a" in command and "-p" in command
            assert kwargs["timeout"] == trust_sources.MACOS_SECURITY_TIMEOUT
            assert kwargs["capture_output"] is True
        assert any("login.keychain" in " ".join(cmd) for cmd, _ in calls)

    def test_timeout_is_handled_and_falls_back(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ):
        fallback = _cert("Mac Fallback")
        bundle = _write_bundle(tmp_path / "mac.pem", fallback)

        def fake_run(command, **kwargs):
            raise subprocess.TimeoutExpired(command, kwargs.get("timeout", 1))

        monkeypatch.setattr(trust_sources.subprocess, "run", fake_run)
        monkeypatch.setattr(trust_sources, "get_trust_store_paths", lambda: [bundle])
        certs = trust_sources.load_macos_system_certificates()
        assert _fingerprints(certs) == _fingerprints([fallback])

    def test_timeout_without_fallback_returns_empty(self, monkeypatch: pytest.MonkeyPatch):
        def fake_run(command, **kwargs):
            raise subprocess.TimeoutExpired(command, 10)

        monkeypatch.setattr(trust_sources.subprocess, "run", fake_run)
        monkeypatch.setattr(trust_sources, "get_trust_store_paths", lambda: [])
        assert trust_sources.load_macos_system_certificates() == []

    def test_missing_security_binary_falls_back(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ):
        fallback = _cert("Missing Binary Fallback")
        bundle = _write_bundle(tmp_path / "mac.pem", fallback)

        def fake_run(command, **kwargs):
            raise FileNotFoundError("security")

        monkeypatch.setattr(trust_sources.subprocess, "run", fake_run)
        monkeypatch.setattr(trust_sources, "get_trust_store_paths", lambda: [bundle])
        certs = trust_sources.load_macos_system_certificates()
        assert _fingerprints(certs) == _fingerprints([fallback])


class TestLinuxTrustSource:
    def _patch_empty_native_sources(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(trust_sources, "get_trust_store_paths", lambda: [])
        monkeypatch.setattr(trust_sources, "LINUX_HOST_TRUST_PATHS", ())
        monkeypatch.setattr(
            trust_sources.ssl,
            "get_default_verify_paths",
            lambda: SimpleNamespace(cafile=None, capath=None),
        )
        monkeypatch.setattr(trust_sources.shutil, "which", lambda name: None)

    def test_loads_bundles_host_paths_capath_p11kit_and_dedupes(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ):
        bundle_cert = _cert("Bundle Root")
        host_cert = _cert("Host Root")
        cafile_cert = _cert("Verify CA File")
        capath_cert = _cert("Verify CA Path")
        p11kit_cert = _cert("p11-kit Root")
        duplicate = _cert("Duplicate")
        bundle = _write_bundle(tmp_path / "bundle.pem", bundle_cert, duplicate)
        host_bundle = _write_bundle(tmp_path / "host.pem", host_cert, duplicate)
        cafile = _write_bundle(tmp_path / "verify-ca.pem", cafile_cert)
        capath = tmp_path / "capath"
        capath.mkdir()
        _write_bundle(capath / "one.pem", capath_cert)
        (capath / "broken.pem").write_bytes(b"not a certificate")
        (capath / "subdir").mkdir()

        monkeypatch.setattr(trust_sources, "get_trust_store_paths", lambda: [bundle])
        monkeypatch.setattr(trust_sources, "LINUX_HOST_TRUST_PATHS", (host_bundle,))
        monkeypatch.setattr(
            trust_sources.ssl,
            "get_default_verify_paths",
            lambda: SimpleNamespace(cafile=str(cafile), capath=str(capath)),
        )
        monkeypatch.setattr(
            trust_sources.shutil,
            "which",
            lambda name: "/usr/bin/trust" if name == "trust" else None,
        )
        captured_commands: list[list[str]] = []

        def fake_run(command, **kwargs):
            captured_commands.append(list(command))
            out = Path(command[-1])
            out.write_bytes(
                b"malformed\n"
                + _pem(p11kit_cert)
                + b"-----BEGIN CERTIFICATE-----\nbroken\n-----END CERTIFICATE-----\n"
            )
            return SimpleNamespace(returncode=0, stdout=b"", stderr=b"")

        monkeypatch.setattr(trust_sources.subprocess, "run", fake_run)
        certs = trust_sources.load_linux_system_certificates()
        expected = [bundle_cert, duplicate, host_cert, cafile_cert, capath_cert, p11kit_cert]
        assert _fingerprints(certs) == _fingerprints(expected)
        assert len(certs) == len(expected)
        assert captured_commands
        assert captured_commands[0][0] == "/usr/bin/trust"
        assert "extract" in captured_commands[0]
        assert "--format=pem-bundle" in captured_commands[0]
        assert "--filter=ca-anchors" in captured_commands[0]
        assert "--overwrite" in captured_commands[0]

    def test_p11kit_uses_stdout_when_output_file_missing(self, monkeypatch: pytest.MonkeyPatch):
        self._patch_empty_native_sources(monkeypatch)
        p11kit_cert = _cert("Stdout Root")
        monkeypatch.setattr(trust_sources.shutil, "which", lambda name: "/usr/bin/p11-kit")
        monkeypatch.setattr(
            trust_sources.subprocess,
            "run",
            lambda command, **kwargs: SimpleNamespace(
                returncode=0, stdout=_pem(p11kit_cert), stderr=b""
            ),
        )
        certs = trust_sources.load_linux_system_certificates(include_certifi_fallback=False)
        assert _fingerprints(certs) == _fingerprints([p11kit_cert])

    def test_p11kit_timeout_is_ignored(self, monkeypatch: pytest.MonkeyPatch):
        self._patch_empty_native_sources(monkeypatch)
        monkeypatch.setattr(trust_sources.shutil, "which", lambda name: "/usr/bin/trust")

        def fake_run(command, **kwargs):
            raise subprocess.TimeoutExpired(command, 10)

        monkeypatch.setattr(trust_sources.subprocess, "run", fake_run)
        assert trust_sources.load_linux_system_certificates(include_certifi_fallback=False) == []

    def test_certifi_fallback_only_when_zero_other_certs(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ):
        self._patch_empty_native_sources(monkeypatch)
        certifi_cert = _cert("Certifi Root")
        certifi_bundle = _write_bundle(tmp_path / "certifi.pem", certifi_cert)
        certifi_calls: list[Path] = []

        def fake_where() -> str:
            certifi_calls.append(certifi_bundle)
            return str(certifi_bundle)

        monkeypatch.setattr(certifi, "where", fake_where)
        certs = trust_sources.load_linux_system_certificates()
        assert _fingerprints(certs) == _fingerprints([certifi_cert])
        assert len(certifi_calls) == 1

        # When another source yields certs, certifi must not be consulted.
        bundle_cert = _cert("Primary Root")
        bundle = _write_bundle(tmp_path / "primary.pem", bundle_cert)
        monkeypatch.setattr(trust_sources, "get_trust_store_paths", lambda: [bundle])
        monkeypatch.setattr(
            certifi,
            "where",
            lambda: (_ for _ in ()).throw(AssertionError("certifi must not be called")),
        )
        certs = trust_sources.load_linux_system_certificates()
        assert _fingerprints(certs) == _fingerprints([bundle_cert])

    def test_empty_sources_without_certifi_returns_empty(self, monkeypatch: pytest.MonkeyPatch):
        self._patch_empty_native_sources(monkeypatch)
        monkeypatch.setattr(certifi, "where", lambda: "/nonexistent/certifi.pem")
        assert trust_sources.load_linux_system_certificates() == []

    def test_malformed_and_der_bundles_are_handled(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ):
        self._patch_empty_native_sources(monkeypatch)
        pem_cert = _cert("PEM Bundle")
        der_cert = _cert("DER Bundle")
        pem_bundle = tmp_path / "mixed.pem"
        pem_bundle.write_bytes(
            b"junk\n-----BEGIN CERTIFICATE-----\nbroken\n-----END CERTIFICATE-----\n"
            + _pem(pem_cert)
            + b"trailing junk"
        )
        der_bundle = tmp_path / "single.der"
        der_bundle.write_bytes(_der(der_cert))
        malformed_der = tmp_path / "bad.der"
        malformed_der.write_bytes(b"\x30\x00not-a-cert")
        monkeypatch.setattr(
            trust_sources,
            "get_trust_store_paths",
            lambda: [pem_bundle, der_bundle, malformed_der],
        )
        certs = trust_sources.load_linux_system_certificates(include_certifi_fallback=False)
        assert _fingerprints(certs) == _fingerprints([pem_cert, der_cert])

    def test_p11kit_failure_does_not_raise(self, monkeypatch: pytest.MonkeyPatch):
        self._patch_empty_native_sources(monkeypatch)
        monkeypatch.setattr(trust_sources.shutil, "which", lambda name: "/usr/bin/trust")
        monkeypatch.setattr(
            trust_sources.subprocess,
            "run",
            lambda command, **kwargs: SimpleNamespace(returncode=1, stdout=b"", stderr=b"fail"),
        )
        assert trust_sources.load_linux_system_certificates(include_certifi_fallback=False) == []


class TestPlatformDispatch:
    @pytest.mark.parametrize(
        ("platform", "name"),
        [
            (Platform.WINDOWS, "load_windows_system_certificates"),
            (Platform.MACOS, "load_macos_system_certificates"),
            (Platform.LINUX, "load_linux_system_certificates"),
        ],
    )
    def test_dispatches_to_platform_loader(
        self, monkeypatch: pytest.MonkeyPatch, platform: Platform, name: str
    ):
        sentinel = [_cert("Dispatch")]
        monkeypatch.setattr(trust_sources, "get_platform", lambda: platform)
        monkeypatch.setattr(trust_sources, name, lambda *args, **kwargs: sentinel)
        assert trust_sources.load_platform_system_certificates() == sentinel
        assert trust_sources.load_system_certificates() == sentinel
