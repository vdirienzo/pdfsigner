"""Main entry point for the PySide6 PDFSigner desktop application."""

from __future__ import annotations

import sys
from importlib import metadata
from pathlib import Path

from loguru import logger
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import QApplication

from pdfsigner.config.settings import get_settings
from pdfsigner.gui.main_window import MainWindow
from pdfsigner.gui.theme import apply_theme
from pdfsigner.gui.widgets.ui_kit import install_combo_popup_sizer
from pdfsigner.i18n import set_language

APP_ID = "com.pdfsigner.app"
RESOURCES_DIR = Path(__file__).parent / "resources"
ICON_PATH = RESOURCES_DIR / "icon.png"


def app_version() -> str:
    """Best-effort application version for display and About dialog."""
    try:
        return metadata.version("pdfsigner")
    except Exception:
        return "1.1.0"


def setup_logging() -> None:
    """Configure loguru from persisted settings (same behavior as before)."""
    settings = get_settings()
    logger.remove()
    logger.add(sys.stderr, level=settings.log_level)


class PDFSignerApplication(QApplication):
    """Qt application with theme, language and cross-platform metadata."""

    def __init__(self, argv: list[str] | None = None) -> None:
        super().__init__(list(sys.argv if argv is None else argv))
        self.setApplicationName("PDFSigner")
        self.setApplicationDisplayName("PDFSigner")
        self.setOrganizationName("PDFSigner")
        self.setOrganizationDomain("pdfsigner.app")
        self.setApplicationVersion(app_version())
        try:
            self.setDesktopFileName(APP_ID)
        except Exception as exc:
            logger.debug(f"Could not set desktop file name: {exc}")
        if ICON_PATH.exists():
            self.setWindowIcon(QIcon(str(ICON_PATH)))

        self._theme_mode = "system"
        self._apply_saved_appearance()

        try:
            install_combo_popup_sizer(self)
        except Exception as exc:
            logger.debug(f"Could not install combo popup sizer: {exc}")

        try:
            self.styleHints().colorSchemeChanged.connect(self._on_color_scheme_changed)
        except Exception as exc:
            logger.debug(f"System color-scheme notifications unavailable: {exc}")

    def _apply_saved_appearance(self) -> None:
        try:
            settings = get_settings()
            if settings.language:
                set_language(settings.language)
            self._theme_mode = settings.theme
            apply_theme(self, settings.theme)
        except Exception as exc:  # pragma: no cover - defensive startup
            logger.warning(f"Could not apply saved appearance settings: {exc}")
            apply_theme(self, "system")

    def _on_color_scheme_changed(self, *_args: object) -> None:
        # colorSchemeChanged fires while the old palette is still active;
        # defer re-applying until Qt updates its own palette.
        if self._theme_mode == "system":
            QTimer.singleShot(0, self._reapply_system_theme)

    def _reapply_system_theme(self) -> None:
        try:
            settings = get_settings()
            if settings.theme == "system":
                apply_theme(self, "system")
        except Exception as exc:  # pragma: no cover
            logger.debug(f"Could not re-apply system theme: {exc}")


# Backwards-friendly alias for code that imported the old class name.
PDFSignerApp = PDFSignerApplication


def _initial_files_from_argv(argv: list[str]) -> list[str]:
    """Return existing regular files passed on the command line."""
    paths: list[str] = []
    for arg in argv[1:]:
        if not arg or arg.startswith("-"):
            continue
        candidate = Path(arg).expanduser()
        if candidate.is_file():
            paths.append(str(candidate))
    return paths


def run_gui(argv: list[str] | None = None) -> int:
    """Entry point for ``pdfsigner-gui``."""
    setup_logging()
    args = list(sys.argv if argv is None else argv)
    initial_files = _initial_files_from_argv(args)

    QApplication.setAttribute(Qt.ApplicationAttribute.AA_DontShowIconsInMenus, False)
    app = PDFSignerApplication(args)
    window = MainWindow(initial_files=initial_files)
    window.show()

    settings = get_settings()
    if not settings.dry_run:
        try:
            from pdfsigner.core.setup import NSSChecker

            if not NSSChecker(getattr(settings, "nss_db_path", None)).is_configured():
                QTimer.singleShot(0, lambda: window.show_nss_wizard(auto=True))
        except Exception as exc:
            logger.debug(f"Could not check NSS configuration: {exc}")

    return app.exec()


if __name__ == "__main__":
    sys.exit(run_gui())
