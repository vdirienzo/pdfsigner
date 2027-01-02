"""Tests for the in-memory PKCS#12 session cache and recent profiles."""

from __future__ import annotations

import json
import stat
from pathlib import Path

import pytest

from pdfsigner.config.settings import Settings
from pdfsigner.core.certificate.pkcs12_certificate import (
    pkcs12_file_fingerprint,
)
from pdfsigner.gui import services
from pdfsigner.gui.recent_pkcs12 import (
    MAX_RECENT_PKCS12_PROFILES,
    RecentPkcs12Store,
    validate_pkcs12_profile,
)
from pdfsigner.gui.services import Pkcs12Session
from tests.fixtures.test_certificates import create_basic_pkcs12

SESSION_PASSWORD = "session-secret"  # noqa: S105


class _Clock:
    def __init__(self, value: float = 1000.0) -> None:
        self.value = value

    def __call__(self) -> float:
        return self.value

    def advance(self, seconds: float) -> None:
        self.value += seconds


@pytest.fixture
def p12_choice(tmp_path: Path):
    path, password = create_basic_pkcs12(tmp_path / "signer.p12", password=SESSION_PASSWORD)
    certs = services.load_certificates(dry_run=False, p12_path=path, p12_password=password)
    return path, password, certs[0]


class TestPkcs12Session:
    def test_import_password_is_pending_one_shot_and_not_in_repr(self, p12_choice):
        path, password, choice = p12_choice
        session = Pkcs12Session(password_cache_enabled=False)
        entry = session.remember_import(choice, password)
        assert entry is not None
        assert entry.path == path.resolve()
        assert entry.label == "Test Signer"
        assert entry.serial_number
        assert entry.fingerprint == pkcs12_file_fingerprint(path).sha256
        assert entry.password == password

        session_repr = repr(session)
        entry_repr = repr(entry)
        assert password not in session_repr
        assert password not in entry_repr
        assert password not in str(session)
        assert not hasattr(session, "signer")
        assert not hasattr(session, "keyring")
        assert not hasattr(session, "private_key")
        assert session.has_password(choice) is True

        # Default policy: consumed by the immediate signing batch.
        assert session.take_password(choice) == password
        assert session.take_password(choice) is None
        assert session.password_for(choice) is None
        assert entry.password is None

    def test_changed_or_missing_file_never_reuses_password(self, p12_choice, tmp_path: Path):
        path, password, choice = p12_choice
        session = Pkcs12Session()
        session.remember_import(choice, password)
        assert session.password_for(choice) == password

        # Same path, different bytes/fingerprint -> stale credential rejected.
        other_path = tmp_path / "replacement.p12"
        other_path.write_bytes(path.read_bytes() + b"changed")
        changed_choice = services.certificate_choice_from_pkcs12(
            services.inspect_pkcs12(path, password), other_path
        )
        path.write_bytes(other_path.read_bytes())
        assert session.take_password(changed_choice) is None
        assert session.password_for(changed_choice) is None

        # Missing file cannot unlock anything.
        path.unlink()
        assert session.take_password(choice) is None
        assert session.password_for(choice) is None

    def test_opt_in_cache_reuses_until_timeout_then_clears(self, p12_choice):
        _path, password, choice = p12_choice
        clock = _Clock()
        session = Pkcs12Session(
            password_cache_enabled=True,
            password_cache_timeout_seconds=30,
            clock=clock,
        )
        session.remember_import(choice, password)
        assert session.take_password(choice) == password
        assert session.take_password(choice) == password
        session.mark_batch_completed(choice, success=True)
        assert session.password_for(choice) == password

        clock.advance(30)
        assert session.password_for(choice) is None
        assert session.take_password(choice) is None
        assert session.clear_expired() == 0
        assert session.has_password(choice) is False

    def test_default_completion_clears_password_for_next_batch(self, p12_choice):
        _path, password, choice = p12_choice
        session = Pkcs12Session(password_cache_enabled=False)
        session.remember_import(choice, password)
        assert session.take_password(choice) == password
        session.mark_batch_completed(choice, success=True)
        assert session.password_for(choice) is None
        assert session.take_password(choice) is None

        # A failed batch also clears any cached password.
        cached = Pkcs12Session(password_cache_enabled=True)
        cached.remember_import(choice, password)
        cached.mark_batch_completed(choice, success=False)
        assert cached.password_for(choice) is None

    def test_clear_passwords_cancel_and_configure_disable(self, p12_choice):
        _path, password, choice = p12_choice
        session = Pkcs12Session(password_cache_enabled=True)
        session.remember_import(choice, password)
        metadata = session.remember_metadata(choice)
        assert metadata is not None
        assert session.password_for(choice) == password

        session.clear_passwords()
        assert session.password_for(choice) is None
        assert session.metadata_for(choice) is not None

        session.remember_import(choice, password)
        session.forget_password(choice)
        assert session.password_for(choice) is None

        session.remember_import(choice, password)
        session.configure_password_cache(False, 60)
        assert session.password_cache_enabled is False
        assert session.password_for(choice) is None

        session.remember_import(choice, password)
        session.clear()
        assert len(session) == 0
        assert session.password_for(choice) is None


class TestRecentPkcs12Store:
    def _enable(self, monkeypatch, enabled: bool = True) -> None:
        settings = Settings(remember_pkcs12_profiles=enabled)
        monkeypatch.setattr("pdfsigner.config.settings._settings", settings)
        monkeypatch.setattr("pdfsigner.gui.recent_pkcs12.get_settings", lambda: settings)

    def test_opt_in_disabled_writes_nothing(self, tmp_path: Path, monkeypatch):
        self._enable(monkeypatch, False)
        store_path = tmp_path / "recent_pkcs12.json"
        store = RecentPkcs12Store(path=store_path)
        path, _password = create_basic_pkcs12(tmp_path / "signer.p12")
        assert store.add_from_file(path, label="Signer", serial="123") is None
        assert store.profiles() == []
        assert not store_path.exists()

    def test_profiles_store_only_safe_metadata_with_0600_and_max_five(
        self, tmp_path: Path, monkeypatch
    ):
        self._enable(monkeypatch, True)
        store_path = tmp_path / "recent_pkcs12.json"
        store = RecentPkcs12Store(path=store_path)
        paths = []
        for index in range(7):
            path, password = create_basic_pkcs12(
                tmp_path / f"signer-{index}.p12",
                password=f"secret-{index}",
                common_name=f"Signer {index}",
            )
            paths.append((path, password))
            profile = store.add_from_file(path, label=f"Signer {index}", serial=f"{index}")
            assert profile is not None

        assert stat.S_IMODE(store_path.stat().st_mode) == 0o600
        raw = json.loads(store_path.read_text(encoding="utf-8"))
        assert len(raw) == MAX_RECENT_PKCS12_PROFILES == 5
        serialized = store_path.read_text(encoding="utf-8").lower()
        for _path, password in paths:
            assert password.lower() not in serialized
        for entry in raw:
            assert set(entry) == {
                "path",
                "label",
                "fingerprint",
                "serial",
                "mtime",
                "added_at",
            }
            assert "password" not in entry
            assert "secret" not in entry
            assert len(entry["fingerprint"]) == 64
            assert entry["mtime"] > 0

        profiles = store.profiles()
        assert len(profiles) == 5
        assert profiles[0].path == paths[-1][0].resolve()
        assert profiles[0].label == "Signer 6"

    def test_changed_and_missing_files_are_reset(self, tmp_path: Path, monkeypatch):
        self._enable(monkeypatch, True)
        store_path = tmp_path / "recent_pkcs12.json"
        store = RecentPkcs12Store(path=store_path)
        path, _password = create_basic_pkcs12(tmp_path / "signer.p12")
        profile = store.add_from_file(path, label="Signer", serial="42")
        assert profile is not None
        assert validate_pkcs12_profile(profile) == "ok"
        assert len(store.profiles()) == 1

        path.write_bytes(path.read_bytes() + b"tampered")
        assert validate_pkcs12_profile(profile) == "changed"
        assert store.profiles() == []
        assert json.loads(store_path.read_text(encoding="utf-8")) == []

        path2, _password2 = create_basic_pkcs12(tmp_path / "signer2.p12")
        store.add_from_file(path2, label="Signer 2", serial="43")
        path2.unlink()
        assert RecentPkcs12Store(path=store_path).profiles() == []

    def test_removal_and_clear(self, tmp_path: Path, monkeypatch):
        self._enable(monkeypatch, True)
        store_path = tmp_path / "recent_pkcs12.json"
        store = RecentPkcs12Store(path=store_path)
        path, _password = create_basic_pkcs12(tmp_path / "signer.p12")
        store.add_from_file(path, label="Signer", serial="1")
        assert store.remove(path) is True
        assert store.remove(path) is False
        assert store.profiles() == []
        store.add_from_file(path, label="Signer", serial="1")
        store.clear()
        assert store.profiles() == []
        assert not store_path.exists()
