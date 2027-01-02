"""
trust_store.py - Certificate trust store management

Author: Homero Thompson del Lago del Terror

Manages trusted Root CA certificates from system store and
custom CA additions for certificate chain validation.

Cross-platform support: Linux, macOS, Windows.
"""

from __future__ import annotations

import hashlib
import os
import re
import threading
import time
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from loguru import logger

from pdfsigner.core.platform import get_app_config_dir, get_trust_store_paths, trust_sources

MAX_CERTIFICATE_BYTES = 1024 * 1024
SYSTEM_CA_CACHE_TTL_SECONDS = 300.0
SYSTEM_CA_CACHE_TTL = SYSTEM_CA_CACHE_TTL_SECONDS
_FINGERPRINT_PATTERN = re.compile(r"^[0-9a-f]{64}$")


def _certificate_fingerprint(cert: x509.Certificate) -> str:
    """Return the lowercase SHA-256 hex fingerprint of a certificate."""
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _parse_certificate_bytes(data: bytes, source: str) -> x509.Certificate:
    """Parse a single PEM or DER certificate, raising ValueError on failure."""
    if len(data) > MAX_CERTIFICATE_BYTES:
        raise ValueError(
            f"Certificate file exceeds maximum size of {MAX_CERTIFICATE_BYTES} bytes: {source}"
        )
    try:
        if b"-----BEGIN CERTIFICATE-----" in data:
            certs = x509.load_pem_x509_certificates(data)
            if len(certs) != 1:
                raise ValueError("Certificate file must contain exactly one certificate")
            return certs[0]
        return x509.load_der_x509_certificate(data)
    except ValueError:
        raise
    except Exception as exc:
        raise ValueError(f"Failed to parse certificate from {source}: {exc}") from exc


def _is_self_signed(cert: x509.Certificate) -> bool:
    """Return True when subject == issuer and the self-signature verifies."""
    if cert.subject != cert.issuer:
        return False
    try:
        cert.verify_directly_issued_by(cert)
    except Exception:
        return False
    return True


def _normalize_loaded_certificates(raw: Any) -> list[x509.Certificate]:
    """Normalize a loader result into certificate objects, skipping invalid items."""
    if raw is None:
        return []
    if isinstance(raw, (bytes, bytearray)):
        return trust_sources.parse_certificates(bytes(raw))
    if isinstance(raw, x509.Certificate):
        raw = [raw]
    result: list[x509.Certificate] = []
    seen: set[str] = set()
    try:
        items = list(raw)
    except Exception:
        return []
    for item in items:
        certs: list[x509.Certificate] = []
        if isinstance(item, x509.Certificate):
            certs = [item]
        elif isinstance(item, (bytes, bytearray, str)):
            certs = trust_sources.parse_certificates(
                bytes(item) if isinstance(item, (bytes, bytearray)) else item.encode("utf-8")
            )
        elif isinstance(item, (tuple, list)) and item:
            certs = trust_sources.parse_certificates(
                bytes(item[0]) if isinstance(item[0], (bytes, bytearray)) else b""
            )
        for cert in certs:
            try:
                fingerprint = _certificate_fingerprint(cert)
            except Exception as exc:
                logger.debug(f"Skipping certificate without fingerprint: {exc}")
                continue
            if fingerprint not in seen:
                seen.add(fingerprint)
                result.append(cert)
    return result


class TrustStore:
    """
    Manages trusted Root CA certificates.

    Loads system Root CAs through an injectable native loader or explicit
    bundle paths, persisted custom CAs and explicitly trusted self-signed
    certificates. Custom certificates are persisted as ``<sha256>.pem`` files
    under ``custom_ca_dir`` with restrictive permissions and reloaded on
    startup.

    System bundles are cached per path, mtime and size; native loader results
    are cached for ``SYSTEM_CA_CACHE_TTL_SECONDS`` and can be refreshed
    explicitly with ``force_refresh=True``.
    """

    def __init__(
        self,
        custom_ca_dir: Path | None = None,
        *,
        system_ca_loader: Callable[[], Any] | None = None,
        system_ca_paths: Iterable[str | Path] | None = None,
        system_ca_cache_ttl: float | None = None,
    ):
        """Initialize trust store and load persisted custom certificates."""
        self._lock = threading.RLock()
        # Legacy subject-DER index kept for backwards compatibility.
        self._trusted_certs: dict[bytes, x509.Certificate] = {}
        self._trusted_fingerprints: dict[str, x509.Certificate] = {}
        self._custom_certs: dict[str, x509.Certificate] = {}
        self._system_certs: dict[str, x509.Certificate] = {}
        self._system_fingerprints: set[str] = set()
        self._system_cache: dict[tuple[str, int, int], list[x509.Certificate]] = {}
        self._system_ca_loader = system_ca_loader
        self._system_ca_paths_explicit = system_ca_paths is not None
        self._native_cache: list[x509.Certificate] = []
        self._native_cache_at: float | None = None
        self._native_cache_valid = False
        ttl = (
            SYSTEM_CA_CACHE_TTL_SECONDS
            if system_ca_cache_ttl is None
            else float(system_ca_cache_ttl)
        )
        self._system_ca_cache_ttl = max(0.0, ttl)

        self.custom_ca_dir = (
            Path(custom_ca_dir)
            if custom_ca_dir is not None
            else get_app_config_dir() / "trusted_cas"
        )
        # Get platform-specific CA paths unless explicit paths were injected.
        if system_ca_paths is None:
            self._system_ca_paths = list(get_trust_store_paths())
        elif isinstance(system_ca_paths, (str, Path)):
            self._system_ca_paths = [Path(system_ca_paths)]
        else:
            self._system_ca_paths = [Path(p) for p in system_ca_paths]
        self._initial_system_ca_paths = list(self._system_ca_paths)
        self.load_custom_cas()

    @property
    def get_system_ca_paths(self) -> list[str]:
        """Get system CA paths."""
        return [str(p) for p in self._system_ca_paths]

    # Backwards compatibility alias
    SYSTEM_CA_PATHS = get_system_ca_paths

    @property
    def system_ca_cache_ttl(self) -> float:
        """Return the native system trust loader cache TTL in seconds."""
        return self._system_ca_cache_ttl

    # ------------------------------------------------------------------
    # Custom / trusted certificate persistence
    # ------------------------------------------------------------------
    def _ensure_custom_dir(self) -> None:
        self.custom_ca_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        try:
            os.chmod(self.custom_ca_dir, 0o700)
        except OSError as exc:  # pragma: no cover - platform dependent
            logger.debug(f"Could not set trust directory permissions: {exc}")

    def _read_certificate_file_bytes(self, cert_path: str | Path) -> bytes:
        path = Path(cert_path)
        if not path.exists():
            raise FileNotFoundError(f"Certificate file not found: {cert_path}")
        try:
            if path.stat().st_size > MAX_CERTIFICATE_BYTES:
                raise ValueError(
                    f"Certificate file exceeds maximum size of {MAX_CERTIFICATE_BYTES} bytes: "
                    f"{cert_path}"
                )
            return path.read_bytes()
        except ValueError:
            raise
        except OSError as exc:
            raise ValueError(f"Failed to read certificate from {cert_path}: {exc}") from exc

    def _load_certificate_file(self, cert_path: str | Path) -> x509.Certificate:
        data = self._read_certificate_file_bytes(cert_path)
        return _parse_certificate_bytes(data, str(cert_path))

    def _persist_certificate(self, cert: x509.Certificate) -> Path:
        self._ensure_custom_dir()
        fingerprint = _certificate_fingerprint(cert)
        target = self.custom_ca_dir / f"{fingerprint}.pem"
        if target.exists():
            try:
                os.chmod(target, 0o600)
            except OSError:  # pragma: no cover - platform dependent
                pass
            return target

        pem = cert.public_bytes(serialization.Encoding.PEM)
        tmp_name = f".{fingerprint}.{os.getpid()}.{threading.get_ident()}.tmp"
        tmp_path = self.custom_ca_dir / tmp_name
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(pem)
                handle.flush()
                os.fsync(handle.fileno())
            os.replace(tmp_path, target)
            try:
                os.chmod(target, 0o600)
            except OSError:  # pragma: no cover - platform dependent
                pass
        except BaseException:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise
        return target

    def _register_trusted(
        self,
        cert: x509.Certificate,
        *,
        custom: bool = False,
        system: bool = False,
    ) -> None:
        fingerprint = _certificate_fingerprint(cert)
        subject_der = cert.subject.public_bytes()
        self._trusted_fingerprints[fingerprint] = cert
        if custom:
            self._custom_certs[fingerprint] = cert
            self._trusted_certs[subject_der] = cert
        elif system:
            self._system_fingerprints.add(fingerprint)
            self._system_certs[fingerprint] = cert
            custom_subjects = {
                custom_cert.subject.public_bytes() for custom_cert in self._custom_certs.values()
            }
            if subject_der not in custom_subjects:
                self._trusted_certs[subject_der] = cert
        else:
            self._trusted_certs[subject_der] = cert

    def _restore_subject_index(self, subject_der: bytes) -> None:
        """Restore the legacy subject index to a remaining trusted certificate."""
        for cert in self._custom_certs.values():
            if cert.subject.public_bytes() == subject_der:
                self._trusted_certs[subject_der] = cert
                return
        for cert in self._system_certs.values():
            if cert.subject.public_bytes() == subject_der:
                self._trusted_certs[subject_der] = cert
                return
        self._trusted_certs.pop(subject_der, None)

    def _unregister_custom(self, fingerprint: str) -> bool:
        cert = self._custom_certs.pop(fingerprint, None)
        removed = cert is not None
        if fingerprint not in self._system_fingerprints:
            self._trusted_fingerprints.pop(fingerprint, None)
        if cert is not None:
            subject_der = cert.subject.public_bytes()
            current = self._trusted_certs.get(subject_der)
            if current is cert or (
                current is not None and _certificate_fingerprint(current) == fingerprint
            ):
                self._restore_subject_index(subject_der)
        return removed

    def _validate_custom_ca(self, cert: x509.Certificate, source: str) -> None:
        try:
            basic_constraints = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        except x509.ExtensionNotFound as exc:
            raise ValueError(
                f"Certificate is not a CA certificate (BasicConstraints.ca must be True): {source}"
            ) from exc
        except Exception as exc:
            raise ValueError(f"Failed to inspect certificate extensions: {exc}") from exc
        if not basic_constraints.ca:
            raise ValueError(
                f"Certificate is not a CA certificate (BasicConstraints.ca must be True): {source}"
            )

    def _add_custom_ca_bytes(self, data: bytes, source: str) -> x509.Certificate:
        cert = _parse_certificate_bytes(data, source)
        self._validate_custom_ca(cert, source)
        with self._lock:
            self._persist_certificate(cert)
            self._register_trusted(cert, custom=True)
        logger.info(f"Added custom CA: {cert.subject.rfc4514_string()}")
        return cert

    def add_custom_ca_bytes(self, data: bytes) -> x509.Certificate:
        """Parse, validate and persist a custom Root CA from PEM/DER bytes."""
        return self._add_custom_ca_bytes(bytes(data), "<memory>")

    def add_custom_ca(self, cert_path: str | Path) -> x509.Certificate:
        """
        Add and persist a custom Root CA certificate (PEM or DER).

        Args:
            cert_path: Path to certificate file (max 1 MB)

        Returns:
            The parsed certificate

        Raises:
            FileNotFoundError: If certificate file not found
            ValueError: If certificate cannot be parsed or is not a CA
        """
        data = self._read_certificate_file_bytes(cert_path)
        return self.add_custom_ca_bytes(data)

    def _add_trusted_certificate_bytes(self, data: bytes, source: str) -> x509.Certificate:
        cert = _parse_certificate_bytes(data, source)
        if not _is_self_signed(cert):
            raise ValueError(
                f"Certificate is not self-signed; use add_custom_ca for CA certificates: {source}"
            )
        with self._lock:
            self._persist_certificate(cert)
            self._register_trusted(cert, custom=True)
        logger.info(f"Added trusted self-signed certificate: {cert.subject.rfc4514_string()}")
        return cert

    def add_trusted_certificate_bytes(self, data: bytes) -> x509.Certificate:
        """Parse, validate and persist a self-signed certificate from PEM/DER bytes."""
        return self._add_trusted_certificate_bytes(bytes(data), "<memory>")

    def add_trusted_certificate(self, cert_path: str | Path) -> x509.Certificate:
        """
        Add and persist a self-signed certificate as an explicit trust anchor.

        This supports explicitly trusting a self-signed signing certificate
        without requiring BasicConstraints.ca=True.

        Args:
            cert_path: Path to PEM or DER certificate file (max 1 MB)

        Returns:
            The parsed certificate

        Raises:
            FileNotFoundError: If certificate file not found
            ValueError: If certificate cannot be parsed or is not self-signed
        """
        data = self._read_certificate_file_bytes(cert_path)
        return self.add_trusted_certificate_bytes(data)

    def remove_custom_ca(self, fingerprint_sha256: str) -> bool:
        """Remove a persisted custom CA/trusted certificate by SHA-256 fingerprint."""
        if not isinstance(fingerprint_sha256, str) or not _FINGERPRINT_PATTERN.fullmatch(
            fingerprint_sha256
        ):
            raise ValueError("Fingerprint must be a lowercase 64-character SHA-256 hex digest")

        with self._lock:
            path = self.custom_ca_dir / f"{fingerprint_sha256}.pem"
            removed = self._unregister_custom(fingerprint_sha256)
            try:
                path.unlink()
                removed = True
            except FileNotFoundError:
                pass
        if removed:
            logger.info(f"Removed custom trust certificate: {fingerprint_sha256}")
        return removed

    def load_custom_cas(self) -> list[x509.Certificate]:
        """Reload persisted custom certificates from disk under the lock."""
        with self._lock:
            new_custom: dict[str, x509.Certificate] = {}
            if self.custom_ca_dir.is_dir():
                for path in sorted(self.custom_ca_dir.glob("*.pem")):
                    if not path.is_file():
                        continue
                    try:
                        if path.stat().st_size > MAX_CERTIFICATE_BYTES:
                            continue
                        data = path.read_bytes()
                        cert = _parse_certificate_bytes(data, str(path))
                    except Exception as exc:
                        logger.debug(f"Skipping unreadable custom certificate {path}: {exc}")
                        continue
                    new_custom[_certificate_fingerprint(cert)] = cert

            for fingerprint in list(self._custom_certs):
                if fingerprint not in new_custom:
                    self._unregister_custom(fingerprint)
            for cert in new_custom.values():
                self._register_trusted(cert, custom=True)
            return list(self._custom_certs.values())

    def list_custom_cas(self) -> list[x509.Certificate]:
        """Return a snapshot of currently loaded custom trust certificates."""
        with self._lock:
            return list(self._custom_certs.values())

    # ------------------------------------------------------------------
    # System trust roots
    # ------------------------------------------------------------------
    def _load_system_bundle(self, ca_path: Path) -> list[x509.Certificate]:
        data = ca_path.read_bytes()
        certs: list[x509.Certificate] = []
        if b"-----BEGIN CERTIFICATE-----" in data:
            parts = data.split(b"-----BEGIN CERTIFICATE-----")
            for part in parts[1:]:
                end = part.find(b"-----END CERTIFICATE-----")
                if end < 0:
                    continue
                block = b"-----BEGIN CERTIFICATE-----" + part[:end] + b"-----END CERTIFICATE-----"
                try:
                    certs.append(x509.load_pem_x509_certificate(block))
                except Exception as exc:
                    logger.debug(f"Skipping malformed certificate block in {ca_path}: {exc}")
        else:
            try:
                certs.append(x509.load_der_x509_certificate(data))
            except Exception as exc:
                logger.debug(f"Skipping malformed DER bundle {ca_path}: {exc}")
        return certs

    def _system_paths_overridden(self) -> bool:
        if self._system_ca_paths_explicit:
            return True
        current = [Path(path) for path in self._system_ca_paths]
        return current != self._initial_system_ca_paths

    def _load_bundle_paths_locked(self, *, force_refresh: bool = False) -> list[x509.Certificate]:
        loaded: dict[str, x509.Certificate] = {}
        for ca_path in self._system_ca_paths:
            ca_path = Path(ca_path)
            try:
                if not ca_path.exists() or not ca_path.is_file():
                    continue
                stat = ca_path.stat()
            except OSError as exc:
                logger.debug(f"Could not stat system CA bundle {ca_path}: {exc}")
                continue
            cache_key = (str(ca_path), stat.st_mtime_ns, stat.st_size)
            certs = None if force_refresh else self._system_cache.get(cache_key)
            if certs is None:
                try:
                    certs = self._load_system_bundle(ca_path)
                except OSError as exc:
                    logger.debug(f"Could not read system CA bundle {ca_path}: {exc}")
                    continue
                logger.info(f"Loaded {len(certs)} system Root CAs from {ca_path}")
                self._system_cache[cache_key] = certs
            for cert in certs:
                try:
                    fingerprint = _certificate_fingerprint(cert)
                except Exception as exc:
                    logger.debug(f"Skipping certificate without fingerprint: {exc}")
                    continue
                loaded.setdefault(fingerprint, cert)
        return list(loaded.values())

    def _load_native_system_cas_locked(
        self, *, force_refresh: bool = False
    ) -> list[x509.Certificate]:
        now = time.monotonic()
        if (
            not force_refresh
            and self._native_cache_valid
            and self._native_cache_at is not None
            and (now - self._native_cache_at) < self._system_ca_cache_ttl
        ):
            return list(self._native_cache)
        loader = self._system_ca_loader
        if loader is None:
            loader = trust_sources.load_platform_system_certificates
        try:
            raw = loader()
            certs = _normalize_loaded_certificates(raw)
        except Exception as exc:
            logger.debug(f"Could not load native system trust roots: {exc}")
            certs = []
        self._native_cache = certs
        self._native_cache_at = now
        self._native_cache_valid = True
        return list(certs)

    def _replace_system_certs(self, certs: Iterable[x509.Certificate]) -> None:
        new_by_fingerprint: dict[str, x509.Certificate] = {}
        for cert in certs:
            try:
                fingerprint = _certificate_fingerprint(cert)
            except Exception as exc:
                logger.debug(f"Skipping certificate without fingerprint: {exc}")
                continue
            new_by_fingerprint.setdefault(fingerprint, cert)

        for fingerprint in list(self._system_certs):
            if fingerprint in new_by_fingerprint:
                continue
            old_cert = self._system_certs.pop(fingerprint)
            self._system_fingerprints.discard(fingerprint)
            if fingerprint not in self._custom_certs:
                self._trusted_fingerprints.pop(fingerprint, None)
            subject_der = old_cert.subject.public_bytes()
            current = self._trusted_certs.get(subject_der)
            if current is old_cert or (
                current is not None and _certificate_fingerprint(current) == fingerprint
            ):
                self._restore_subject_index(subject_der)

        for fingerprint, cert in new_by_fingerprint.items():
            if fingerprint in self._system_certs:
                continue
            self._register_trusted(cert, system=True)

    def load_system_cas(self, force_refresh: bool = False) -> list[x509.Certificate]:
        """
        Load Root CA certificates from native system sources and bundles.

        Missing bundles and malformed blocks are ignored. Bundle results are
        cached per path, mtime and size; native loader results use a TTL cache
        (300 seconds by default) that can be bypassed with ``force_refresh``.

        Returns:
            List of loaded certificates (empty if no system source exists)
        """
        with self._lock:
            if force_refresh:
                self._native_cache_valid = False
                self._native_cache = []
                self._native_cache_at = None
                self._system_cache.clear()

            explicit_loader = self._system_ca_loader is not None
            paths_overridden = self._system_paths_overridden()

            certs: list[x509.Certificate] = []
            if explicit_loader:
                certs.extend(self._load_native_system_cas_locked(force_refresh=force_refresh))
                if paths_overridden:
                    certs.extend(self._load_bundle_paths_locked(force_refresh=force_refresh))
            elif paths_overridden:
                certs.extend(self._load_bundle_paths_locked(force_refresh=force_refresh))
            else:
                certs.extend(self._load_native_system_cas_locked(force_refresh=force_refresh))
                # Native loaders include configured bundles on supported
                # platforms; if they produced nothing, still honor configured
                # bundle paths (cached per path, mtime and size).
                if not certs:
                    certs.extend(self._load_bundle_paths_locked(force_refresh=force_refresh))

            deduped: dict[str, x509.Certificate] = {}
            for cert in certs:
                try:
                    deduped.setdefault(_certificate_fingerprint(cert), cert)
                except Exception as exc:
                    logger.debug(f"Skipping certificate without fingerprint: {exc}")
                    continue
            self._replace_system_certs(deduped.values())
            return list(deduped.values())

    def refresh_system_cas(self) -> list[x509.Certificate]:
        """Force a reload of native/bundle system trust roots."""
        return self.load_system_cas(force_refresh=True)

    def _load_pem_bundle(self, path: str) -> list[x509.Certificate]:
        """Legacy helper: load all valid certificates from a PEM bundle."""
        certs: list[x509.Certificate] = []
        with self._lock:
            for cert in self._load_system_bundle(Path(path)):
                fingerprint = _certificate_fingerprint(cert)
                if fingerprint not in self._system_fingerprints:
                    self._register_trusted(cert, system=True)
                certs.append(cert)
        return certs

    def _ensure_system_loaded_locked(self) -> None:
        try:
            self.load_system_cas()
        except Exception as exc:  # pragma: no cover - defensive
            logger.debug(f"Lazy system trust load failed: {exc}")

    def get_trust_roots(
        self, include_system: bool = True, force_refresh: bool = False
    ) -> list[x509.Certificate]:
        """Return deduplicated trust roots, optionally including system roots."""
        roots: list[x509.Certificate] = []
        seen: set[str] = set()

        def _add(cert: x509.Certificate) -> None:
            try:
                fingerprint = _certificate_fingerprint(cert)
            except Exception:
                return
            if fingerprint not in seen:
                seen.add(fingerprint)
                roots.append(cert)

        with self._lock:
            for cert in self._custom_certs.values():
                _add(cert)
            if include_system:
                try:
                    self.load_system_cas(force_refresh=force_refresh)
                except Exception as exc:  # pragma: no cover - defensive
                    logger.debug(f"Could not load system trust roots: {exc}")
                for cert in self._system_certs.values():
                    _add(cert)
            for cert in self._trusted_certs.values():
                try:
                    fingerprint = _certificate_fingerprint(cert)
                except Exception as exc:
                    logger.debug(f"Skipping certificate without fingerprint: {exc}")
                    continue
                if include_system or fingerprint not in self._system_fingerprints:
                    _add(cert)
        return roots

    # ------------------------------------------------------------------
    # Legacy lookup API
    # ------------------------------------------------------------------
    def is_trusted(self, cert: x509.Certificate) -> bool:
        """
        Check if certificate is in trust store.

        Lazily loads system roots when the certificate is not already present.

        Args:
            cert: Certificate to check

        Returns:
            True if certificate is trusted
        """
        with self._lock:
            try:
                fingerprint = _certificate_fingerprint(cert)
            except Exception:
                fingerprint = ""
            if fingerprint and fingerprint in self._trusted_fingerprints:
                return True
            subject_der = cert.subject.public_bytes()
            if subject_der in self._trusted_certs:
                return True
            self._ensure_system_loaded_locked()
            if fingerprint and fingerprint in self._trusted_fingerprints:
                return True
            return cert.subject.public_bytes() in self._trusted_certs

    def get_issuer(self, cert: x509.Certificate) -> x509.Certificate | None:
        """
        Find issuer certificate in trust store.

        Args:
            cert: Certificate whose issuer to find

        Returns:
            Issuer certificate if found, None otherwise
        """
        issuer_der = cert.issuer.public_bytes()
        with self._lock:
            issuer = self._trusted_certs.get(issuer_der)
            if issuer is not None:
                return issuer
            self._ensure_system_loaded_locked()
            return self._trusted_certs.get(issuer_der)

    def get_certificate_by_subject(self, subject_der: bytes) -> x509.Certificate | None:
        """
        Get certificate by DER-encoded subject.

        Lazily loads system roots when the subject is not already indexed.

        Args:
            subject_der: DER-encoded subject name

        Returns:
            Certificate if found, None otherwise
        """
        with self._lock:
            cert = self._trusted_certs.get(subject_der)
            if cert is not None:
                return cert
            self._ensure_system_loaded_locked()
            return self._trusted_certs.get(subject_der)

    @property
    def trusted_count(self) -> int:
        """Get count of trusted certificates."""
        with self._lock:
            return len(self._trusted_certs)

    @property
    def custom_count(self) -> int:
        """Get count of custom CA certificates."""
        with self._lock:
            return len(self._custom_certs)

    def clear_custom_cas(self) -> None:
        """Remove all custom CA certificates from memory (files are kept)."""
        with self._lock:
            for fingerprint in list(self._custom_certs):
                self._unregister_custom(fingerprint)
            self._custom_certs.clear()
        logger.info("Cleared all custom CA certificates from memory")
