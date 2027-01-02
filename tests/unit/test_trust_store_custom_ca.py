"""Tests for persistent custom trust roots and trusted self-signed certificates."""

from __future__ import annotations

import hashlib
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from pdfsigner.core.certificate import trust_store as trust_store_module
from pdfsigner.core.certificate.trust_store import TrustStore


def _name(cn: str) -> x509.Name:
    return x509.Name(
        [
            x509.NameAttribute(NameOID.COUNTRY_NAME, "AR"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "PDFSigner Tests"),
            x509.NameAttribute(NameOID.COMMON_NAME, cn),
        ]
    )


def _generate_cert(
    cn: str,
    *,
    issuer_cert: x509.Certificate | None = None,
    issuer_key=None,
    ca: bool = True,
    self_signed: bool = True,
    valid_from: datetime | None = None,
    valid_to: datetime | None = None,
) -> tuple[x509.Certificate, object]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    now = datetime.now(UTC)
    subject = _name(cn)
    issuer = subject if self_signed or issuer_cert is None else issuer_cert.subject
    signing_key = key if issuer_key is None and self_signed else (issuer_key or key)
    if issuer_cert is not None and issuer_key is not None:
        issuer = issuer_cert.subject
        signing_key = issuer_key
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(valid_from or now - timedelta(days=1))
        .not_valid_after(valid_to or now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(key.public_key()),
            critical=False,
        )
        .sign(signing_key, hashes.SHA256())
    )
    return cert, key


def _write_pem(cert: x509.Certificate, path: Path) -> Path:
    path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return path


def _fingerprint(cert: x509.Certificate) -> str:
    return hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).hexdigest()


def _fingerprints(certs: list[x509.Certificate]) -> list[str]:
    return [_fingerprint(cert) for cert in certs]


@pytest.fixture
def isolated_config_dir(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    config_dir = tmp_path / "config"
    monkeypatch.setattr(trust_store_module, "get_app_config_dir", lambda: config_dir)
    return config_dir


@pytest.fixture
def ca_dir(tmp_path: Path) -> Path:
    return tmp_path / "trusted_cas"


@pytest.fixture
def root_cert() -> x509.Certificate:
    cert, _ = _generate_cert("Test Root CA", ca=True)
    return cert


@pytest.fixture
def leaf_cert():
    return _generate_cert("Test Leaf", ca=False, self_signed=True)


class TestTrustStoreInitialization:
    def test_default_dir_uses_app_config_dir(self, isolated_config_dir: Path):
        store = TrustStore()
        assert store.custom_ca_dir == isolated_config_dir / "trusted_cas"

    def test_custom_dir_and_initial_load(self, ca_dir: Path, root_cert: x509.Certificate):
        ca_dir.mkdir(parents=True)
        (ca_dir / f"{_fingerprint(root_cert)}.pem").write_bytes(
            root_cert.public_bytes(serialization.Encoding.PEM)
        )
        store = TrustStore(custom_ca_dir=ca_dir)
        assert store.custom_count == 1
        assert store.is_trusted(root_cert)
        assert [_fingerprint(c) for c in store.list_custom_cas()] == [_fingerprint(root_cert)]

    def test_load_custom_cas_snapshot_reads_disk_and_skips_corrupt(
        self, ca_dir: Path, root_cert: x509.Certificate
    ):
        ca_dir.mkdir(parents=True)
        _write_pem(root_cert, ca_dir / f"{_fingerprint(root_cert)}.pem")
        (ca_dir / "not-a-cert.pem").write_text("garbage", encoding="utf-8")
        store = TrustStore(custom_ca_dir=ca_dir)
        loaded = store.load_custom_cas()
        assert len(loaded) == 1
        assert loaded[0].serial_number == root_cert.serial_number
        assert len(store.list_custom_cas()) == 1


class TestAddCustomCa:
    def test_accepts_pem_ca_and_persists_between_instances(
        self, ca_dir: Path, root_cert: x509.Certificate, tmp_path: Path
    ):
        cert_path = _write_pem(root_cert, tmp_path / "root.pem")
        store = TrustStore(custom_ca_dir=ca_dir)
        added = store.add_custom_ca(cert_path)
        assert added.serial_number == root_cert.serial_number
        expected_path = ca_dir / f"{_fingerprint(root_cert)}.pem"
        assert expected_path.exists()
        assert stat.S_IMODE(expected_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(ca_dir.stat().st_mode) == 0o700

        reloaded = TrustStore(custom_ca_dir=ca_dir)
        assert reloaded.custom_count == 1
        assert reloaded.is_trusted(root_cert)

    def test_accepts_der_ca(self, ca_dir: Path, root_cert: x509.Certificate, tmp_path: Path):
        cert_path = tmp_path / "root.der"
        cert_path.write_bytes(root_cert.public_bytes(serialization.Encoding.DER))
        store = TrustStore(custom_ca_dir=ca_dir)
        added = store.add_custom_ca(cert_path)
        assert added.serial_number == root_cert.serial_number
        assert (ca_dir / f"{_fingerprint(root_cert)}.pem").exists()

    def test_rejects_non_ca(self, ca_dir: Path, tmp_path: Path):
        leaf, _ = _generate_cert("Not A CA", ca=False)
        cert_path = _write_pem(leaf, tmp_path / "leaf.pem")
        store = TrustStore(custom_ca_dir=ca_dir)
        with pytest.raises(ValueError, match="CA"):
            store.add_custom_ca(cert_path)
        assert store.custom_count == 0

    def test_rejects_missing_and_malformed_and_oversized(self, ca_dir: Path, tmp_path: Path):
        store = TrustStore(custom_ca_dir=ca_dir)
        with pytest.raises(FileNotFoundError):
            store.add_custom_ca(tmp_path / "missing.pem")
        malformed = tmp_path / "bad.pem"
        malformed.write_bytes(b"not a certificate")
        with pytest.raises(ValueError):
            store.add_custom_ca(malformed)
        oversized = tmp_path / "big.pem"
        oversized.write_bytes(b"x" * (1024 * 1024 + 1))
        with pytest.raises(ValueError, match="size"):
            store.add_custom_ca(oversized)

    def test_duplicate_is_idempotent(
        self, ca_dir: Path, root_cert: x509.Certificate, tmp_path: Path
    ):
        cert_path = _write_pem(root_cert, tmp_path / "root.pem")
        store = TrustStore(custom_ca_dir=ca_dir)
        store.add_custom_ca(cert_path)
        store.add_custom_ca(str(cert_path))
        assert store.custom_count == 1
        assert len(list(ca_dir.glob("*.pem"))) == 1

    def test_legacy_string_path_supported(
        self, ca_dir: Path, root_cert: x509.Certificate, tmp_path: Path
    ):
        cert_path = _write_pem(root_cert, tmp_path / "root.pem")
        store = TrustStore(custom_ca_dir=ca_dir)
        store.add_custom_ca(str(cert_path))
        assert store.is_trusted(root_cert)
        assert (
            store.get_issuer(root_cert) is not None
            or store.get_certificate_by_subject(root_cert.subject.public_bytes()) is not None
        )


class TestAddTrustedCertificate:
    def test_accepts_self_signed_leaf_and_persists(
        self, ca_dir: Path, leaf_cert: tuple[x509.Certificate, object], tmp_path: Path
    ):
        cert, _ = leaf_cert
        cert_path = _write_pem(cert, tmp_path / "leaf.pem")
        store = TrustStore(custom_ca_dir=ca_dir)
        added = store.add_trusted_certificate(cert_path)
        assert added.serial_number == cert.serial_number
        assert store.custom_count == 1
        reloaded = TrustStore(custom_ca_dir=ca_dir)
        assert reloaded.custom_count == 1
        assert reloaded.is_trusted(cert)
        assert reloaded.load_custom_cas()[0].serial_number == cert.serial_number

    def test_accepts_ec_self_signed(self, ca_dir: Path, tmp_path: Path):
        key = ec.generate_private_key(ec.SECP256R1())
        now = datetime.now(UTC)
        subject = _name("EC Self Signed")
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(subject)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=30))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .sign(key, hashes.SHA256())
        )
        cert_path = _write_pem(cert, tmp_path / "ec.pem")
        store = TrustStore(custom_ca_dir=ca_dir)
        store.add_trusted_certificate(cert_path)
        assert store.is_trusted(cert)

    def test_rejects_non_self_signed(self, ca_dir: Path, tmp_path: Path):
        root, root_key = _generate_cert("Root", ca=True)
        leaf, _ = _generate_cert(
            "Issued Leaf", issuer_cert=root, issuer_key=root_key, ca=False, self_signed=False
        )
        cert_path = _write_pem(leaf, tmp_path / "leaf.pem")
        store = TrustStore(custom_ca_dir=ca_dir)
        with pytest.raises(ValueError, match="self-signed"):
            store.add_trusted_certificate(cert_path)
        assert store.custom_count == 0


class TestRemoveAndClear:
    def test_remove_validates_fingerprint_and_deletes_only_that_file(
        self, ca_dir: Path, tmp_path: Path
    ):
        ca1, _ = _generate_cert("CA One", ca=True)
        ca2, _ = _generate_cert("CA Two", ca=True)
        store = TrustStore(custom_ca_dir=ca_dir)
        store.add_custom_ca(_write_pem(ca1, tmp_path / "ca1.pem"))
        store.add_custom_ca(_write_pem(ca2, tmp_path / "ca2.pem"))
        fp1 = _fingerprint(ca1)
        fp2 = _fingerprint(ca2)

        with pytest.raises(ValueError):
            store.remove_custom_ca("../" + fp1)
        with pytest.raises(ValueError):
            store.remove_custom_ca("ABC")
        with pytest.raises(ValueError):
            store.remove_custom_ca(fp1.upper())

        assert store.remove_custom_ca(fp1) is True
        assert not (ca_dir / f"{fp1}.pem").exists()
        assert (ca_dir / f"{fp2}.pem").exists()
        assert not store.is_trusted(ca1)
        assert store.is_trusted(ca2)
        assert store.remove_custom_ca(fp1) is False

    def test_clear_custom_cas_is_memory_only(
        self, ca_dir: Path, root_cert: x509.Certificate, tmp_path: Path
    ):
        store = TrustStore(custom_ca_dir=ca_dir)
        store.add_custom_ca(_write_pem(root_cert, tmp_path / "root.pem"))
        store.clear_custom_cas()
        assert store.custom_count == 0
        assert not store.is_trusted(root_cert)
        assert (ca_dir / f"{_fingerprint(root_cert)}.pem").exists()
        reloaded = TrustStore(custom_ca_dir=ca_dir)
        assert reloaded.custom_count == 1


class TestSystemRootsAndTrustRoots:
    def test_load_system_cas_without_bundle_returns_empty(
        self, isolated_config_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        monkeypatch.setattr(
            store,
            "_system_ca_paths",
            [tmp_path / "does-not-exist.pem"],
        )
        assert store.load_system_cas() == []

    def test_load_system_cas_ignores_malformed_blocks_and_caches(
        self, tmp_path: Path, root_cert: x509.Certificate
    ):
        other, _ = _generate_cert("Second Root", ca=True)
        bundle = tmp_path / "bundle.pem"
        bundle.write_bytes(
            b"garbage\n"
            + root_cert.public_bytes(serialization.Encoding.PEM)
            + b"\n-----BEGIN CERTIFICATE-----\nbroken\n-----END CERTIFICATE-----\n"
            + other.public_bytes(serialization.Encoding.PEM)
        )
        store = TrustStore(custom_ca_dir=tmp_path / "cas")
        store._system_ca_paths = [bundle]
        certs = store.load_system_cas()
        assert len(certs) == 2
        assert {c.serial_number for c in certs} == {root_cert.serial_number, other.serial_number}
        assert store.load_system_cas() is not certs

    def test_get_trust_roots_combines_system_and_custom_deduped(
        self, ca_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        system_cert, _ = _generate_cert("System Root", ca=True)
        custom_cert, _ = _generate_cert("Custom Root", ca=True)
        bundle = _write_pem(system_cert, tmp_path / "bundle.pem")
        store = TrustStore(custom_ca_dir=ca_dir)
        store.add_custom_ca(_write_pem(custom_cert, tmp_path / "custom.pem"))
        store._system_ca_paths = [bundle]
        roots = store.get_trust_roots(include_system=True)
        fps = [_fingerprint(c) for c in roots]
        assert len(fps) == len(set(fps)) == 2
        assert set(fps) == {_fingerprint(system_cert), _fingerprint(custom_cert)}

        custom_only = store.get_trust_roots(include_system=False)
        assert [_fingerprint(c) for c in custom_only] == [_fingerprint(custom_cert)]

    def test_get_trust_roots_never_raises_without_system_bundle(self, ca_dir: Path, tmp_path: Path):
        store = TrustStore(custom_ca_dir=ca_dir)
        store._system_ca_paths = [tmp_path / "missing.pem"]
        assert store.get_trust_roots(include_system=True) == []


class TestLegacyCompatibility:
    def test_issuer_lookup_and_system_ca_paths_property(
        self, ca_dir: Path, root_cert: x509.Certificate, tmp_path: Path
    ):
        root, root_key = _generate_cert("Legacy Root", ca=True)
        leaf, _ = _generate_cert(
            "Legacy Leaf", issuer_cert=root, issuer_key=root_key, ca=False, self_signed=False
        )
        store = TrustStore(custom_ca_dir=ca_dir)
        store.add_custom_ca(_write_pem(root, tmp_path / "root.pem"))
        assert store.is_trusted(root)
        assert store.get_issuer(leaf) is not None
        assert store.get_issuer(leaf).serial_number == root.serial_number  # type: ignore[union-attr]
        assert store.get_certificate_by_subject(root.subject.public_bytes()) is not None
        assert isinstance(store.get_system_ca_paths, list)
        assert store.SYSTEM_CA_PATHS is not None
        assert store.trusted_count >= 1


class TestSystemSubjectIndexPreservation:
    def test_removing_custom_ca_restores_system_cert_subject_index(
        self, ca_dir: Path, tmp_path: Path
    ):
        system_cert, system_key = _generate_cert("Shared Subject CA", ca=True)
        bundle = _write_pem(system_cert, tmp_path / "bundle.pem")
        store = TrustStore(custom_ca_dir=ca_dir)
        store._system_ca_paths = [bundle]
        store.load_system_cas()
        subject_der = system_cert.subject.public_bytes()
        assert store.get_certificate_by_subject(subject_der) is not None

        custom_cert, custom_key = _generate_cert("Shared Subject CA", ca=True)
        custom_file = _write_pem(custom_cert, tmp_path / "custom-same-subject.pem")
        store.add_custom_ca(custom_file)
        assert store.get_certificate_by_subject(subject_der).serial_number == (
            custom_cert.serial_number
        )  # type: ignore[union-attr]

        # A leaf issued by the system CA must resolve its issuer after removal.
        leaf_cert, _ = _generate_cert(
            "Shared Subject Leaf",
            issuer_cert=system_cert,
            issuer_key=system_key,
            ca=False,
            self_signed=False,
        )
        fp = _fingerprint(custom_cert)
        assert store.remove_custom_ca(fp) is True
        restored = store.get_certificate_by_subject(subject_der)
        assert restored is not None
        assert restored.serial_number == system_cert.serial_number
        issuer = store.get_issuer(leaf_cert)
        assert issuer is not None
        assert issuer.serial_number == system_cert.serial_number
        assert store.is_trusted(system_cert) is True
        # Custom key material should not remain in the trusted fingerprint map.
        assert fp not in store._trusted_fingerprints


class TestByteLevelPersistence:
    def test_add_custom_ca_bytes_accepts_pem_and_der_and_persists(
        self, ca_dir: Path, root_cert: x509.Certificate
    ):
        store = TrustStore(custom_ca_dir=ca_dir)
        added = store.add_custom_ca_bytes(root_cert.public_bytes(serialization.Encoding.DER))
        assert added.serial_number == root_cert.serial_number
        expected = ca_dir / f"{_fingerprint(root_cert)}.pem"
        assert expected.exists()
        assert stat.S_IMODE(expected.stat().st_mode) == 0o600

        second, _ = _generate_cert("Second CA", ca=True)
        store.add_custom_ca_bytes(second.public_bytes(serialization.Encoding.PEM))
        assert store.custom_count == 2
        reloaded = TrustStore(custom_ca_dir=ca_dir)
        assert reloaded.custom_count == 2
        assert reloaded.is_trusted(root_cert)
        assert reloaded.is_trusted(second)

    def test_add_custom_ca_bytes_rejects_non_ca_self_signed_and_garbage(
        self, ca_dir: Path
    ):
        leaf, _ = _generate_cert("Leaf Not CA", ca=False)
        store = TrustStore(custom_ca_dir=ca_dir)
        with pytest.raises(ValueError, match="CA"):
            store.add_custom_ca_bytes(leaf.public_bytes(serialization.Encoding.PEM))
        with pytest.raises(ValueError):
            store.add_custom_ca_bytes(b"not a certificate")
        with pytest.raises(ValueError, match="size"):
            store.add_custom_ca_bytes(b"x" * (1024 * 1024 + 1))
        assert store.custom_count == 0

    def test_add_trusted_certificate_bytes_accepts_self_signed_leaf(
        self, ca_dir: Path, leaf_cert: tuple[x509.Certificate, object]
    ):
        cert, _ = leaf_cert
        store = TrustStore(custom_ca_dir=ca_dir)
        added = store.add_trusted_certificate_bytes(
            cert.public_bytes(serialization.Encoding.DER)
        )
        assert added.serial_number == cert.serial_number
        reloaded = TrustStore(custom_ca_dir=ca_dir)
        assert reloaded.custom_count == 1
        assert reloaded.is_trusted(cert)
        assert reloaded.get_certificate_by_subject(cert.subject.public_bytes()) is not None

    def test_add_trusted_certificate_bytes_rejects_non_self_signed(
        self, ca_dir: Path, tmp_path: Path
    ):
        root, root_key = _generate_cert("Root", ca=True)
        leaf, _ = _generate_cert(
            "Issued Leaf", issuer_cert=root, issuer_key=root_key, ca=False, self_signed=False
        )
        store = TrustStore(custom_ca_dir=ca_dir)
        with pytest.raises(ValueError, match="self-signed"):
            store.add_trusted_certificate_bytes(
                leaf.public_bytes(serialization.Encoding.PEM)
            )
        assert store.custom_count == 0


class TestSystemLoaderInjectionAndCache:
    def test_injected_loader_is_used_and_cached(
        self, ca_dir: Path
    ):
        system_cert, _ = _generate_cert("Injected System Root", ca=True)
        calls: list[int] = []

        def loader():
            calls.append(1)
            return [system_cert]

        store = TrustStore(custom_ca_dir=ca_dir, system_ca_loader=loader)
        first = store.load_system_cas()
        second = store.load_system_cas()
        assert calls == [1]
        assert _fingerprint(system_cert) in {_fingerprint(c) for c in first}
        assert first == second
        assert store.is_trusted(system_cert)

    def test_native_cache_ttl_is_300_seconds_and_force_refresh_reloads(
        self, ca_dir: Path, monkeypatch: pytest.MonkeyPatch
    ):
        first_cert, _ = _generate_cert("System Root One", ca=True)
        second_cert, _ = _generate_cert("System Root Two", ca=True)
        responses = [[first_cert], [second_cert]]
        calls: list[int] = []
        now = [1000.0]

        def loader():
            calls.append(1)
            return responses[min(len(calls) - 1, len(responses) - 1)]

        monkeypatch.setattr(trust_store_module.time, "monotonic", lambda: now[0])
        store = TrustStore(custom_ca_dir=ca_dir, system_ca_loader=loader)
        assert store.system_ca_cache_ttl == 300.0
        first = store.load_system_cas()
        assert _fingerprint(first_cert) in {_fingerprint(c) for c in first}
        assert len(calls) == 1

        now[0] += 299.0
        assert _fingerprint(first_cert) in {
            _fingerprint(c) for c in store.load_system_cas()
        }
        assert len(calls) == 1

        now[0] += 2.0
        refreshed = store.load_system_cas()
        assert len(calls) == 2
        assert _fingerprint(second_cert) in {_fingerprint(c) for c in refreshed}
        assert not store.is_trusted(first_cert)
        assert store.is_trusted(second_cert)

        store.load_system_cas(force_refresh=True)
        assert len(calls) == 3

    def test_force_refresh_via_get_trust_roots(
        self, ca_dir: Path
    ):
        cert, _ = _generate_cert("Force Root", ca=True)
        calls: list[int] = []

        def loader():
            calls.append(1)
            return [cert]

        store = TrustStore(custom_ca_dir=ca_dir, system_ca_loader=loader)
        store.get_trust_roots(include_system=True)
        store.get_trust_roots(include_system=True)
        assert len(calls) == 1
        store.get_trust_roots(include_system=True, force_refresh=True)
        assert len(calls) == 2

    def test_lazy_lookup_consults_system_roots(
        self, ca_dir: Path
    ):
        root_cert, root_key = _generate_cert("Lazy System Root", ca=True)
        leaf_cert, _ = _generate_cert(
            "Lazy Issued Leaf",
            issuer_cert=root_cert,
            issuer_key=root_key,
            ca=False,
            self_signed=False,
        )
        calls: list[int] = []

        def loader():
            calls.append(1)
            return [root_cert]

        store = TrustStore(custom_ca_dir=ca_dir, system_ca_loader=loader)
        assert calls == []
        assert store.is_trusted(root_cert) is True
        assert len(calls) == 1
        assert store.get_certificate_by_subject(root_cert.subject.public_bytes()) is not None
        assert store.get_issuer(leaf_cert) is not None
        assert len(calls) == 1
        assert store.get_issuer(leaf_cert).serial_number == root_cert.serial_number  # type: ignore[union-attr]

    def test_loader_failure_preserves_custom_roots(
        self, ca_dir: Path, tmp_path: Path
    ):
        custom_cert, _ = _generate_cert("Custom Survives", ca=True)
        store = TrustStore(custom_ca_dir=ca_dir)
        store.add_custom_ca(_write_pem(custom_cert, tmp_path / "custom.pem"))

        def failing_loader():
            raise RuntimeError("native store unavailable")

        store._system_ca_loader = failing_loader
        assert store.load_system_cas() == []
        roots = store.get_trust_roots(include_system=True)
        assert [_fingerprint(c) for c in roots] == [_fingerprint(custom_cert)]
        assert store.is_trusted(custom_cert)
        assert store.custom_count == 1

    def test_empty_system_loader_is_fail_closed_without_custom(
        self, ca_dir: Path
    ):
        store = TrustStore(custom_ca_dir=ca_dir, system_ca_loader=lambda: [])
        assert store.load_system_cas() == []
        assert store.get_trust_roots(include_system=True) == []
        other, _ = _generate_cert("Unrelated", ca=True)
        assert store.is_trusted(other) is False

    def test_system_ca_paths_injection_uses_bundle_without_native_fallback(
        self, ca_dir: Path, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ):
        bundle_cert, _ = _generate_cert("Explicit Bundle Root", ca=True)
        bundle = _write_pem(bundle_cert, tmp_path / "explicit.pem")

        def forbidden(*args, **kwargs):
            raise AssertionError("native loader must not run when paths are injected")

        monkeypatch.setattr(
            trust_store_module.trust_sources,
            "load_platform_system_certificates",
            forbidden,
        )
        store = TrustStore(custom_ca_dir=ca_dir, system_ca_paths=[bundle])
        certs = store.load_system_cas()
        assert _fingerprints(certs) == [_fingerprint(bundle_cert)]
        assert store.is_trusted(bundle_cert)

    def test_bundle_cache_reloads_when_mtime_or_size_changes(
        self, ca_dir: Path, tmp_path: Path
    ):
        first, _ = _generate_cert("Bundle One", ca=True)
        second, _ = _generate_cert("Bundle Two", ca=True)
        bundle = _write_pem(first, tmp_path / "bundle.pem")
        import os

        store = TrustStore(custom_ca_dir=ca_dir, system_ca_paths=[bundle])
        assert _fingerprints(store.load_system_cas()) == [_fingerprint(first)]
        assert len(store._system_cache) == 1

        _write_pem(second, bundle)
        current = bundle.stat().st_mtime_ns
        os.utime(bundle, ns=(current + 2_000_000_000, current + 2_000_000_000))
        assert _fingerprints(store.load_system_cas()) == [_fingerprint(second)]

    def test_loader_bytes_and_asn1_like_items_are_normalized(
        self, ca_dir: Path
    ):
        cert, _ = _generate_cert("Bytes Loader Root", ca=True)
        store = TrustStore(
            custom_ca_dir=ca_dir,
            system_ca_loader=lambda: [
                cert.public_bytes(serialization.Encoding.PEM),
                b"malformed",
                (cert.public_bytes(serialization.Encoding.DER), True),
            ],
        )
        certs = store.load_system_cas()
        assert _fingerprints(certs) == [_fingerprint(cert)]

    def test_custom_subject_priority_survives_lazy_system_load(
        self, ca_dir: Path, tmp_path: Path
    ):
        system_cert, _ = _generate_cert("Same Subject CA", ca=True)
        custom_cert, _ = _generate_cert("Same Subject CA", ca=True)
        store = TrustStore(custom_ca_dir=ca_dir, system_ca_loader=lambda: [system_cert])
        store.add_custom_ca(_write_pem(custom_cert, tmp_path / "custom.pem"))
        assert store.is_trusted(system_cert)
        subject_der = system_cert.subject.public_bytes()
        assert store.get_certificate_by_subject(subject_der).serial_number == (
            custom_cert.serial_number
        )  # type: ignore[union-attr]
        assert store.remove_custom_ca(_fingerprint(custom_cert)) is True
        assert store.get_certificate_by_subject(subject_der).serial_number == (
            system_cert.serial_number
        )  # type: ignore[union-attr]
