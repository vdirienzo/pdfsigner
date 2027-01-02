"""Consistency checks for version metadata and release documentation."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

from pdfsigner import __version__
from pdfsigner.api.config import APISettings
from pdfsigner.gui import app as gui_app
from pdfsigner.gui.dialogs import about_dialog

ROOT = Path(__file__).resolve().parents[2]
PYPROJECT = ROOT / "pyproject.toml"
DEBIAN_CHANGELOG = ROOT / "debian" / "changelog"
CHANGELOG = ROOT / "CHANGELOG.md"
METAINFO = ROOT / "data" / "com.pdfsigner.app.metainfo.xml"
SNAPCRAFT = ROOT / "snap" / "snapcraft.yaml"
WINDOWS_INSTALLER = ROOT / "installers" / "windows" / "PDFSigner.iss"
UV_LOCK = ROOT / "uv.lock"


def _pyproject() -> dict:
    return tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))


def _version_tuple(version: str) -> tuple[int, ...]:
    return tuple(int(part) for part in version.split("."))


def test_dunder_version_is_semver() -> None:
    assert re.fullmatch(r"\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?", __version__)


def test_pyproject_version_matches_package_version() -> None:
    project = _pyproject()["project"]
    if "version" in project:
        assert project["version"] == __version__
    else:
        assert "version" in project.get("dynamic", [])
        hatch_version = _pyproject().get("tool", {}).get("hatch", {}).get("version", {})
        assert hatch_version.get("path") == "src/pdfsigner/__init__.py"
        assert project.get("name") == "pdfsigner"


def test_pyproject_description_is_current() -> None:
    description = _pyproject()["project"]["description"]
    assert "PKCS#11" in description
    assert "PKCS#12" in description
    assert "SafeNet 5110" not in description


def test_about_and_gui_app_use_dunder_version() -> None:
    assert about_dialog.FALLBACK_VERSION == __version__
    assert about_dialog._app_version() == __version__
    assert gui_app.app_version() == __version__


def test_api_version_defaults_to_package_version() -> None:
    settings = APISettings()
    assert settings.api_version == __version__
    assert "PKCS#11" in settings.api_description
    assert "PKCS#12" in settings.api_description
    assert "encrypted-PDF" in settings.api_description


def test_debian_changelog_version_matches_package_version() -> None:
    first_line = DEBIAN_CHANGELOG.read_text(encoding="utf-8").splitlines()[0]
    match = re.match(r"pdfsigner \(([^)]+)\)", first_line)
    assert match is not None, first_line
    debian_version = match.group(1)
    upstream, _, revision = debian_version.rpartition("-")
    upstream_version = upstream if upstream and revision.isdigit() else debian_version
    assert upstream_version == __version__


def test_changelog_has_unreleased_sections_and_current_version() -> None:
    text = CHANGELOG.read_text(encoding="utf-8")
    assert "## [Unreleased]" in text
    assert f"## [{__version__}]" in text
    versions = re.findall(r"^## \[([^\]]+)\]", text, re.MULTILINE)
    assert versions[0] == "Unreleased"
    release_versions = [version for version in versions if version != "Unreleased"]
    assert release_versions[0] == __version__
    assert versions.count(__version__) == 1
    version_tuples = [_version_tuple(version) for version in release_versions]
    assert version_tuples == sorted(version_tuples, reverse=True)
    assert all(version <= _version_tuple(__version__) for version in version_tuples)

    release = text.split(f"## [{__version__}]", 1)[1]
    release = re.split(r"\n## \[", release, maxsplit=1)[0]
    assert re.match(r" - \d{4}-\d{2}-\d{2}\b", release)
    for heading in ("### Added", "### Changed", "### Fixed"):
        assert heading in release
    for keyword in ("PKCS#12", "Trust Issuer", "QR", "encrypted", "auto-verification"):
        assert keyword in release


def test_appstream_metainfo_latest_release_matches_package_version() -> None:
    versions = re.findall(r'<release version="([^"]+)"', METAINFO.read_text(encoding="utf-8"))
    assert versions
    assert versions[0] == __version__


def test_snapcraft_version_matches_package_version() -> None:
    text = SNAPCRAFT.read_text(encoding="utf-8")
    match = re.search(r"^version:\s*['\"]?([^'\"\s]+)", text, re.MULTILINE)
    assert match is not None
    assert match.group(1) == __version__


def test_windows_installer_default_version_matches_package_version() -> None:
    text = WINDOWS_INSTALLER.read_text(encoding="utf-8")
    match = re.search(r'#define MyAppVersion "([^"]+)"', text)
    assert match is not None
    assert match.group(1) == __version__


def test_uv_lock_version_matches_package_version() -> None:
    lock = tomllib.loads(UV_LOCK.read_text(encoding="utf-8"))
    packages = [package for package in lock["package"] if package["name"] == "pdfsigner"]
    assert len(packages) == 1
    assert packages[0]["version"] == __version__
