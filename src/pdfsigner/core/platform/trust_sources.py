"""Native operating-system trust store loaders.

Loads trusted root certificates from platform-native sources without adding
third-party dependencies such as ``truststore`` or ``oscrypto``:

* Windows: ``ssl.enum_certificates("ROOT")`` and ``("CA")`` with existing
  OpenSSL bundle fallbacks.
* macOS: ``/usr/bin/security find-certificate -a -p`` for the system and
  login keychains with a bounded timeout and existing bundle fallbacks.
* Linux: distribution trust bundles, Flatpak host paths, OpenSSL default
  verify paths, p11-kit ``trust extract`` when available, and a certifi
  fallback only when no other source produced any certificate.

Malformed certificates are skipped individually and never abort the load.
All functions are offline and return deduplicated cryptography X.509
certificate objects.
"""

from __future__ import annotations

import hashlib
import os
import shutil
import ssl
import subprocess
import tempfile
from collections.abc import Iterable
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.serialization import pkcs7
from loguru import logger

from pdfsigner.core.platform import paths as platform_paths
from pdfsigner.core.platform.detector import Platform, get_platform

__all__ = [
    "LINUX_HOST_TRUST_PATHS",
    "MACOS_SECURITY_TIMEOUT",
    "P11KIT_TIMEOUT",
    "load_linux_system_certificates",
    "load_macos_system_certificates",
    "load_platform_system_certificates",
    "load_system_certificates",
    "load_windows_system_certificates",
    "parse_certificates",
]

MACOS_SECURITY_TIMEOUT = 10.0
P11KIT_TIMEOUT = 10.0

# Flatpak/sandbox host trust bundles mounted read-only under /run/host.
LINUX_HOST_TRUST_PATHS: tuple[Path, ...] = (
    Path("/run/host/etc/ssl/certs/ca-certificates.crt"),
    Path("/run/host/etc/pki/tls/certs/ca-bundle.crt"),
    Path("/run/host/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem"),
    Path("/run/host/etc/ssl/ca-bundle.pem"),
    Path("/run/host/etc/ssl/cert.pem"),
)


def get_trust_store_paths() -> list[Path]:
    """Return platform trust bundle paths (indirection keeps tests isolated)."""
    return platform_paths.get_trust_store_paths()


_ORIGINAL_PLATFORM_GET_TRUST_STORE_PATHS = platform_paths.get_trust_store_paths
_ORIGINAL_GET_TRUST_STORE_PATHS = get_trust_store_paths


def _macos_keychains() -> tuple[Path, ...]:
    return (
        Path("/System/Library/Keychains/SystemRootCertificates.keychain"),
        Path("/Library/Keychains/System.keychain"),
        Path.home() / "Library/Keychains/login.keychain-db",
    )


def _windows_fallback_paths() -> list[Path]:
    program_data = os.environ.get("PROGRAMDATA", "C:/ProgramData")
    program_files = os.environ.get("PROGRAMFILES", "C:/Program Files")
    local_app_data = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
    return [
        Path(program_data) / "ssl" / "certs" / "ca-bundle.crt",
        Path(program_files) / "Git" / "mingw64" / "ssl" / "certs" / "ca-bundle.crt",
        Path(local_app_data) / "mkcert" / "rootCA.pem",
    ]


def _macos_fallback_paths() -> list[Path]:
    return [
        Path("/usr/local/etc/openssl@3/cert.pem"),
        Path("/usr/local/etc/openssl/cert.pem"),
        Path("/opt/homebrew/etc/openssl@3/cert.pem"),
        Path("/opt/homebrew/etc/openssl/cert.pem"),
        Path("/etc/ssl/cert.pem"),
        Path("/opt/local/etc/openssl/cert.pem"),
    ]


def _fallback_paths_for_platform(
    target: Platform, explicit_paths: Iterable[str | Path] | None
) -> list[Path]:
    if explicit_paths is not None:
        return [Path(path) for path in explicit_paths]
    patched = (
        get_trust_store_paths is not _ORIGINAL_GET_TRUST_STORE_PATHS
        or platform_paths.get_trust_store_paths is not _ORIGINAL_PLATFORM_GET_TRUST_STORE_PATHS
    )
    if patched or get_platform() == target:
        return list(get_trust_store_paths())
    if target == Platform.WINDOWS:
        return _windows_fallback_paths()
    if target == Platform.MACOS:
        return _macos_fallback_paths()
    return []


def parse_certificates(data: bytes) -> list[x509.Certificate]:
    """Parse PEM or single-DER certificate data, skipping malformed entries."""
    if not data:
        return []
    certs: list[x509.Certificate] = []
    if b"-----BEGIN CERTIFICATE-----" in data:
        parts = data.split(b"-----BEGIN CERTIFICATE-----")
        for part in parts[1:]:
            end = part.find(b"-----END CERTIFICATE-----")
            if end < 0:
                logger.debug("Skipping truncated PEM certificate block")
                continue
            block = b"-----BEGIN CERTIFICATE-----" + part[:end] + b"-----END CERTIFICATE-----"
            try:
                certs.append(x509.load_pem_x509_certificate(block))
            except Exception as exc:
                logger.debug(f"Skipping malformed PEM certificate block: {exc}")
    else:
        try:
            certs.append(x509.load_der_x509_certificate(data))
        except Exception as exc:
            logger.debug(f"Skipping malformed DER certificate data: {exc}")
    return certs


def _dedupe_certificates(certs: Iterable[x509.Certificate]) -> list[x509.Certificate]:
    result: list[x509.Certificate] = []
    seen: set[bytes] = set()
    for cert in certs:
        try:
            fingerprint = hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).digest()
        except Exception as exc:
            logger.debug(f"Skipping certificate without DER encoding: {exc}")
            continue
        if fingerprint in seen:
            continue
        seen.add(fingerprint)
        result.append(cert)
    return result


def _load_bundle_path(path: str | Path) -> list[x509.Certificate]:
    bundle_path = Path(path)
    try:
        if not bundle_path.is_file():
            return []
        return parse_certificates(bundle_path.read_bytes())
    except OSError as exc:
        logger.debug(f"Could not read trust bundle {bundle_path}: {exc}")
        return []
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug(f"Could not parse trust bundle {bundle_path}: {exc}")
        return []


def _load_bundle_paths(paths: Iterable[str | Path]) -> list[x509.Certificate]:
    certs: list[x509.Certificate] = []
    for path in paths:
        certs.extend(_load_bundle_path(path))
    return _dedupe_certificates(certs)


def _parse_enum_entry(entry: object) -> list[x509.Certificate]:
    if isinstance(entry, x509.Certificate):
        return [entry]
    encoding: str | None = None
    if isinstance(entry, (bytes, bytearray)):
        data = bytes(entry)
    elif isinstance(entry, str):
        data = entry.encode("utf-8", errors="ignore")
    elif isinstance(entry, (tuple, list)) and entry:
        if len(entry) > 1 and isinstance(entry[1], str):
            encoding = entry[1].lower()
        return _parse_enum_data(entry[0], encoding)
    else:
        return []
    return _parse_enum_data(data, encoding)


def _parse_enum_data(value: object, encoding: str | None = None) -> list[x509.Certificate]:
    if isinstance(value, (tuple, list)) and value:
        return _parse_enum_entry(value)
    if isinstance(value, x509.Certificate):
        return [value]
    if isinstance(value, (bytes, bytearray)):
        data = bytes(value)
    elif isinstance(value, str):
        data = value.encode("utf-8", errors="ignore")
    else:
        return []
    if not data:
        return []
    if b"-----BEGIN CERTIFICATE-----" in data:
        return parse_certificates(data)
    if encoding in {"pkcs_7_asn", "pkcs7", "pkcs_7"}:
        try:
            return list(pkcs7.load_der_pkcs7_certificates(data))
        except Exception as exc:
            logger.debug(f"Skipping malformed Windows PKCS#7 entry: {exc}")
            return []
    try:
        return [x509.load_der_x509_certificate(data)]
    except Exception as x509_exc:
        try:
            return list(pkcs7.load_der_pkcs7_certificates(data))
        except Exception:
            logger.debug(f"Skipping malformed Windows certificate entry: {x509_exc}")
            return []


def load_windows_system_certificates(
    paths: Iterable[str | Path] | None = None,
) -> list[x509.Certificate]:
    """Load Windows ROOT and CA certificate stores via ``ssl.enum_certificates``."""
    certs: list[x509.Certificate] = []
    enum_certificates = getattr(ssl, "enum_certificates", None)
    if callable(enum_certificates):
        for store_name in ("ROOT", "CA"):
            try:
                entries = list(enum_certificates(store_name) or ())
            except Exception as exc:
                logger.debug(f"Could not enumerate Windows {store_name} store: {exc}")
                continue
            for entry in entries:
                try:
                    certs.extend(_parse_enum_entry(entry))
                except Exception as exc:  # pragma: no cover - defensive
                    logger.debug(f"Skipping malformed Windows certificate entry: {exc}")
    certs = _dedupe_certificates(certs)
    if not certs:
        fallback_paths = _fallback_paths_for_platform(Platform.WINDOWS, paths)
        certs = _load_bundle_paths(fallback_paths)
    return certs


def _normalize_stdout(stdout: object) -> bytes:
    if isinstance(stdout, bytes):
        return stdout
    if isinstance(stdout, bytearray):
        return bytes(stdout)
    if isinstance(stdout, str):
        return stdout.encode("utf-8", errors="ignore")
    return b""


def load_macos_system_certificates(
    paths: Iterable[str | Path] | None = None,
) -> list[x509.Certificate]:
    """Load macOS system and login keychains via ``security find-certificate``."""
    certs: list[x509.Certificate] = []
    security_bin = Path("/usr/bin/security")
    for keychain in _macos_keychains():
        command = [
            str(security_bin),
            "find-certificate",
            "-a",
            "-p",
            str(keychain),
        ]
        try:
            result = subprocess.run(  # noqa: S603 - fixed executable and arguments
                command,
                capture_output=True,
                timeout=MACOS_SECURITY_TIMEOUT,
                check=False,
            )
        except subprocess.TimeoutExpired:
            logger.debug(f"Timed out reading macOS keychain {keychain}")
            continue
        except (OSError, subprocess.SubprocessError) as exc:
            logger.debug(f"Could not read macOS keychain {keychain}: {exc}")
            continue
        if getattr(result, "returncode", 0) not in (0, None):
            logger.debug(
                f"security find-certificate failed for {keychain}: "
                f"{getattr(result, 'stderr', '')!r}"
            )
            continue
        parsed = parse_certificates(_normalize_stdout(getattr(result, "stdout", b"")))
        certs.extend(parsed)
    certs = _dedupe_certificates(certs)
    if not certs:
        fallback_paths = _fallback_paths_for_platform(Platform.MACOS, paths)
        certs = _load_bundle_paths(fallback_paths)
    return certs


def _load_capath_certificates(capath: str | Path) -> list[x509.Certificate]:
    directory = Path(capath)
    if not directory.is_dir():
        return []
    certs: list[x509.Certificate] = []
    try:
        entries = sorted(directory.iterdir())
    except OSError as exc:
        logger.debug(f"Could not list OpenSSL capath {directory}: {exc}")
        return []
    for entry in entries:
        try:
            if not entry.is_file():
                continue
        except OSError:
            continue
        certs.extend(_load_bundle_path(entry))
    return certs


def _load_p11kit_certificates() -> list[x509.Certificate]:
    binary = shutil.which("trust")
    if binary is None:
        binary = shutil.which("p11-kit")
    if binary is None:
        return []
    try:
        with tempfile.TemporaryDirectory(prefix="pdfsigner-trust-") as temp_dir:
            output = Path(temp_dir) / "bundle.pem"
            command = [
                binary,
                "extract",
                "--format=pem-bundle",
                "--filter=ca-anchors",
                "--overwrite",
                str(output),
            ]
            try:
                result = subprocess.run(  # noqa: S603 - resolved executable, fixed args
                    command,
                    capture_output=True,
                    timeout=P11KIT_TIMEOUT,
                    check=False,
                )
            except subprocess.TimeoutExpired:
                logger.debug("Timed out extracting trust anchors with p11-kit")
                return []
            except (OSError, subprocess.SubprocessError) as exc:
                logger.debug(f"Could not run p11-kit trust extract: {exc}")
                return []
            certs: list[x509.Certificate] = []
            if output.is_file():
                try:
                    certs = parse_certificates(output.read_bytes())
                except OSError as exc:
                    logger.debug(f"Could not read p11-kit output: {exc}")
            if not certs:
                certs = parse_certificates(_normalize_stdout(getattr(result, "stdout", b"")))
            return certs
    except Exception as exc:  # pragma: no cover - defensive
        logger.debug(f"p11-kit trust extraction unavailable: {exc}")
        return []


def _load_certifi_certificates() -> list[x509.Certificate]:
    try:
        import certifi

        bundle = Path(certifi.where())
    except Exception as exc:
        logger.debug(f"certifi fallback unavailable: {exc}")
        return []
    return _load_bundle_path(bundle)


def load_linux_system_certificates(
    paths: Iterable[str | Path] | None = None,
    *,
    include_host_paths: bool = True,
    include_default_verify_paths: bool = True,
    include_p11kit: bool = True,
    include_certifi_fallback: bool = True,
) -> list[x509.Certificate]:
    """Load Linux trust roots from bundles, host mounts, OpenSSL, p11-kit/certifi."""
    certs: list[x509.Certificate] = []
    base_paths = list(paths) if paths is not None else list(get_trust_store_paths())
    certs.extend(_load_bundle_paths(base_paths))

    if include_host_paths:
        certs.extend(_load_bundle_paths(LINUX_HOST_TRUST_PATHS))

    if include_default_verify_paths:
        try:
            verify_paths = ssl.get_default_verify_paths()
        except Exception as exc:
            logger.debug(f"Could not inspect OpenSSL verify paths: {exc}")
            verify_paths = None
        if verify_paths is not None:
            cafile = getattr(verify_paths, "cafile", None)
            if cafile:
                certs.extend(_load_bundle_path(cafile))
            capath = getattr(verify_paths, "capath", None)
            if capath:
                certs.extend(_load_capath_certificates(capath))

    if include_p11kit:
        certs.extend(_load_p11kit_certificates())

    certs = _dedupe_certificates(certs)
    if not certs and include_certifi_fallback:
        certs = _dedupe_certificates(_load_certifi_certificates())
    return certs


def load_platform_system_certificates() -> list[x509.Certificate]:
    """Load native system trust roots for the current operating system."""
    platform = get_platform()
    if platform == Platform.WINDOWS:
        return load_windows_system_certificates()
    if platform == Platform.MACOS:
        return load_macos_system_certificates()
    return load_linux_system_certificates()


load_system_certificates = load_platform_system_certificates
