"""Entry-point smoke tests for the PySide6 application module."""

from __future__ import annotations

from pathlib import Path

import fitz
import pytest
from PySide6.QtGui import QFontDatabase

from pdfsigner.config.settings import Settings

pytestmark = pytest.mark.gui


def test_app_constants_and_resources():
    from pdfsigner.gui import app

    assert app.APP_ID == "com.pdfsigner.app"
    assert app.app_version()
    assert (app.RESOURCES_DIR / "icon.png").is_file()
    assert (Path(app.__file__).parent / "styles.qss").is_file()
    assert callable(app.run_gui)


def test_initial_files_from_argv_filters_flags_and_missing(tmp_path):
    from pdfsigner.gui.app import _initial_files_from_argv

    pdf = tmp_path / "doc.pdf"
    doc = fitz.open()
    doc.new_page()
    doc.save(pdf)
    doc.close()
    missing = tmp_path / "missing.pdf"

    argv = [
        "pdfsigner-gui",
        "--some-flag",
        str(pdf),
        str(missing),
        "-x",
    ]
    assert _initial_files_from_argv(argv) == [str(pdf)]


def test_run_gui_wires_application_window_and_initial_files(monkeypatch, tmp_path):
    from pdfsigner.gui import app as app_module

    pdf = tmp_path / "startup.pdf"
    doc = fitz.open()
    doc.new_page()
    doc.save(pdf)
    doc.close()

    events: dict[str, object] = {}

    class FakeSettings:
        dry_run = True
        log_level = "WARNING"

    class FakeApplication:
        def __init__(self, argv):
            events["argv"] = list(argv)

        def exec(self):
            events["exec_called"] = True
            return 0

    class FakeWindow:
        def __init__(self, initial_files=None):
            events["initial_files"] = initial_files

        def show(self):
            events["shown"] = True

    monkeypatch.setattr(app_module, "setup_logging", lambda: None)
    monkeypatch.setattr(app_module, "PDFSignerApplication", FakeApplication)
    monkeypatch.setattr(app_module, "MainWindow", FakeWindow)
    monkeypatch.setattr(app_module, "get_settings", lambda: FakeSettings())
    monkeypatch.setattr(app_module.QApplication, "setAttribute", lambda *a, **k: None)

    code = app_module.run_gui(["pdfsigner-gui", str(pdf)])
    assert code == 0
    assert events["shown"] is True
    assert events["exec_called"] is True
    assert events["initial_files"] == [str(pdf)]
    assert events["argv"][0] == "pdfsigner-gui"


def test_real_startup_smoke_theme_fonts_window_offscreen(qapp, monkeypatch, tmp_path):
    """Real theme + MainWindow startup without worker fakes (offscreen)."""
    from pdfsigner.gui import main_window as main_module
    from pdfsigner.gui import theme
    from pdfsigner.gui.main_window import MainWindow
    from pdfsigner.gui.recent_files import RecentFilesStore

    assert theme.apply_theme(qapp, "light") == "light"
    families = QFontDatabase.families()
    assert "IBM Plex Sans" in families
    assert qapp.styleSheet().strip()

    settings = Settings(
        nss_db_path=tmp_path / ".nss",
        dry_run=False,
        recent_files_enabled=False,
        pin_cache_enabled=False,
        system_notifications_enabled=False,
        log_level="WARNING",
        theme="light",
        signature_template="default",
    )
    monkeypatch.setattr(main_module, "get_settings", lambda: settings)
    store = RecentFilesStore(path=tmp_path / "recent.json")
    monkeypatch.setattr(main_module, "get_recent_files_store", lambda: store)

    window = MainWindow()
    try:
        window.show()
        qapp.processEvents()
        qapp.processEvents()
        assert window.isVisible()
        assert window.width() >= 760
        assert window.height() >= 540
    finally:
        window.close()
        window.deleteLater()
        qapp.processEvents()


def test_apply_theme_system_syncs_application_theme_mode(qapp):
    from pdfsigner.gui import theme

    had_attr = hasattr(qapp, "_theme_mode")
    previous = getattr(qapp, "_theme_mode", None)
    try:
        qapp._theme_mode = "light"
        resolved = theme.apply_theme(qapp, "system")
        assert resolved in ("light", "dark")
        assert qapp._theme_mode == "system"
    finally:
        if had_attr:
            qapp._theme_mode = previous
        elif hasattr(qapp, "_theme_mode"):
            delattr(qapp, "_theme_mode")
        theme.apply_theme(qapp, "light")


def test_real_startup_icons_and_fonts_loaded(qapp):
    from pdfsigner.gui import icons, theme

    theme.apply_theme(qapp, "light")
    loaded = theme.load_fonts()
    assert "IBM Plex Sans" in loaded
    assert "IBM Plex Serif" in loaded
    assert "IBM Plex Mono" in loaded

    names = icons.available_icons()
    assert len(names) >= 20
    for required in ("add", "check", "document", "help", "lock", "pen", "shield"):
        assert required in names
        assert not icons.icon(required).isNull()
