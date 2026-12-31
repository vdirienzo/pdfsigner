"""Cross-platform theme handling for the PySide6 GUI.

The visual direction is "Tinta y sello": cool paper surfaces, ink typography,
a single verdigris seal accent for primary actions and trust cues, and
semantic soft/strong families for status. Qt's Fusion style provides the
cross-platform base; the palette, bundled fonts and tokenized QSS supply the
identity.
"""

from __future__ import annotations

from pathlib import Path
from string import Template

from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QFont, QFontDatabase, QPalette
from PySide6.QtWidgets import QApplication

STYLESHEET_PATH = Path(__file__).parent / "styles.qss"
RESOURCES_DIR = Path(__file__).parent / "resources"
ICONS_DIR = RESOURCES_DIR / "icons"
UI_ICONS_DIR = ICONS_DIR / "ui"
FONTS_DIR = RESOURCES_DIR / "fonts"

FONT_FAMILY = "IBM Plex Sans"
FONT_SERIF_FAMILY = "IBM Plex Serif"
FONT_MONO_FAMILY = "IBM Plex Mono"

SPACE: dict[str, int] = {"xs": 4, "sm": 8, "md": 12, "lg": 16, "xl": 24}
RADIUS: dict[str, int] = {"sm": 6, "md": 10, "lg": 14}

LIGHT_TOKENS: dict[str, str] = {
    "bg": "#F2F5F3",
    "surface": "#FFFFFF",
    "surface_alt": "#E8EFEC",
    "surface_raised": "#FFFFFF",
    "surface_sunken": "#E8EFEC",
    "ink": "#0F1C1B",
    "ink_soft": "#52615D",
    "muted": "#52615D",
    "faint": "#5F6E6A",
    "border": "#D3DEDA",
    "border_strong": "#7A9089",
    "accent": "#0B6E63",
    "accent_hover": "#095B52",
    "accent_pressed": "#074A43",
    "accent_text": "#FFFFFF",
    "accent_soft": "#DCEFE9",
    "accent_soft_text": "#074E46",
    "success": "#157A46",
    "success_soft": "#E1F3E8",
    "warning": "#7E5200",
    "warning_soft": "#FAF0D8",
    "error": "#B42318",
    "error_soft": "#FCECE9",
    "info": "#1D5B8F",
    "info_soft": "#E5EFF8",
    "selection": "#CBE6DE",
    "focus": "#0B6E63",
    # QColor accepts #AARRGGBB (10% ink shadow)
    "shadow": "#1A0F1C1B",
}

DARK_TOKENS: dict[str, str] = {
    "bg": "#0E1516",
    "surface": "#151F21",
    "surface_alt": "#1C282A",
    "surface_raised": "#1A2628",
    "surface_sunken": "#1C282A",
    "ink": "#E8F0EE",
    "ink_soft": "#9DACA8",
    "muted": "#9DACA8",
    "faint": "#7F908C",
    "border": "#293A3C",
    "border_strong": "#5A7376",
    "accent": "#5CC3B2",
    "accent_hover": "#76D2C2",
    "accent_pressed": "#49AD9D",
    "accent_text": "#06231E",
    "accent_soft": "#173B37",
    "accent_soft_text": "#A5E3D8",
    "success": "#5FC88E",
    "success_soft": "#173726",
    "warning": "#E5B65A",
    "warning_soft": "#3A2E17",
    "error": "#F08A80",
    "error_soft": "#3D201E",
    "info": "#7FB9EA",
    "info_soft": "#1A2E40",
    "selection": "#204A46",
    "focus": "#5CC3B2",
    # 40% black shadow
    "shadow": "#66000000",
}

_active_theme: str | None = None
_font_cache: dict[Path, tuple[str, ...]] = {}


def resolve_theme(theme: str, app: QApplication | None = None) -> str:
    """Resolve ``system`` to light/dark using the current Qt color scheme."""
    if theme in ("light", "dark"):
        return theme
    hints = app.styleHints() if app is not None else QApplication.styleHints()
    try:
        scheme = hints.colorScheme()
        if scheme == Qt.ColorScheme.Dark:
            return "dark"
    except Exception:
        return "light"
    return "light"


def current_tokens() -> dict[str, str]:
    """Return a copy of the tokens for the active theme (defaults to light)."""
    tokens = DARK_TOKENS if _active_theme == "dark" else LIGHT_TOKENS
    return dict(tokens)


def load_fonts() -> tuple[str, ...]:
    """Register bundled IBM Plex fonts once and return loaded family names.

    Missing fonts or a missing fonts directory are tolerated (empty tuple or
    whatever could be loaded). The result is cached per directory path so the
    call is idempotent.
    """
    if QApplication.instance() is None:
        return ()
    try:
        cache_key = FONTS_DIR.resolve()
    except OSError:
        cache_key = FONTS_DIR
    cached = _font_cache.get(cache_key)
    if cached is not None:
        return cached
    families: list[str] = []
    if FONTS_DIR.is_dir():
        for path in sorted(FONTS_DIR.iterdir()):
            if path.suffix.lower() not in {".ttf", ".otf"} or not path.is_file():
                continue
            try:
                font_id = QFontDatabase.addApplicationFont(str(path))
            except Exception:
                font_id = -1
            if font_id < 0:
                continue
            for family in QFontDatabase.applicationFontFamilies(font_id):
                if family not in families:
                    families.append(family)
    result = tuple(families)
    _font_cache[cache_key] = result
    return result


def build_palette(theme: str) -> QPalette:
    """Build a coherent QPalette for the Fusion style."""
    tokens = DARK_TOKENS if theme == "dark" else LIGHT_TOKENS
    palette = QPalette()
    palette.setColor(QPalette.ColorRole.Window, QColor(tokens["bg"]))
    palette.setColor(QPalette.ColorRole.WindowText, QColor(tokens["ink"]))
    palette.setColor(QPalette.ColorRole.Base, QColor(tokens["surface"]))
    palette.setColor(QPalette.ColorRole.AlternateBase, QColor(tokens["surface_alt"]))
    palette.setColor(QPalette.ColorRole.ToolTipBase, QColor(tokens["surface"]))
    palette.setColor(QPalette.ColorRole.ToolTipText, QColor(tokens["ink"]))
    palette.setColor(QPalette.ColorRole.Text, QColor(tokens["ink"]))
    palette.setColor(QPalette.ColorRole.Button, QColor(tokens["surface"]))
    palette.setColor(QPalette.ColorRole.ButtonText, QColor(tokens["ink"]))
    palette.setColor(QPalette.ColorRole.BrightText, QColor(tokens["accent_text"]))
    palette.setColor(QPalette.ColorRole.Highlight, QColor(tokens["accent"]))
    palette.setColor(QPalette.ColorRole.HighlightedText, QColor(tokens["accent_text"]))
    palette.setColor(QPalette.ColorRole.Link, QColor(tokens["accent"]))
    palette.setColor(QPalette.ColorRole.LinkVisited, QColor(tokens["accent_hover"]))
    palette.setColor(QPalette.ColorRole.PlaceholderText, QColor(tokens["faint"]))
    palette.setColor(QPalette.ColorRole.Mid, QColor(tokens["border"]))
    palette.setColor(QPalette.ColorRole.Midlight, QColor(tokens["surface_alt"]))
    palette.setColor(QPalette.ColorRole.Dark, QColor(tokens["border_strong"]))
    palette.setColor(QPalette.ColorRole.Light, QColor(tokens["surface"]))
    palette.setColor(QPalette.ColorRole.Shadow, QColor(tokens["shadow"]))
    for role in (
        QPalette.ColorRole.WindowText,
        QPalette.ColorRole.Text,
        QPalette.ColorRole.ButtonText,
    ):
        palette.setColor(QPalette.ColorGroup.Disabled, role, QColor(tokens["faint"]))
    palette.setColor(
        QPalette.ColorGroup.Disabled,
        QPalette.ColorRole.Base,
        QColor(tokens["surface_alt"]),
    )
    palette.setColor(
        QPalette.ColorGroup.Disabled,
        QPalette.ColorRole.Button,
        QColor(tokens["surface_alt"]),
    )
    return palette


def _asset_tokens(resolved: str) -> dict[str, str]:
    """Absolute POSIX paths injected into QSS for theme-aware icon assets."""
    ui_dir = UI_ICONS_DIR.resolve()
    return {
        "assets": ui_dir.as_posix(),
        "check_icon": (ui_dir / f"check-{resolved}.svg").as_posix(),
        "chevron_icon": (ui_dir / f"chevron-{resolved}.svg").as_posix(),
        "chevron_up_icon": (ui_dir / f"chevron-up-{resolved}.svg").as_posix(),
        "radio_icon": (ui_dir / f"radio-{resolved}.svg").as_posix(),
    }


def render_stylesheet(theme: str) -> str:
    """Return the QSS sheet with design tokens substituted.

    Unknown ``$token`` references raise :class:`ValueError` naming the token so
    typos fail loudly instead of leaking into the rendered stylesheet. A
    missing stylesheet file returns an empty string.
    """
    resolved = "dark" if theme == "dark" else "light"
    tokens = dict(DARK_TOKENS if resolved == "dark" else LIGHT_TOKENS)
    tokens.update(_asset_tokens(resolved))
    try:
        template_text = STYLESHEET_PATH.read_text(encoding="utf-8")
    except OSError:
        return ""
    try:
        return Template(template_text).substitute(tokens)
    except KeyError as exc:
        name = str(exc.args[0]) if exc.args else ""
        raise ValueError(f"Unknown stylesheet token: ${name}") from exc


def apply_theme(app: QApplication, theme: str = "system") -> str:
    """Apply Fusion + fonts + palette + QSS for the requested theme.

    Returns the resolved theme name ("light" or "dark").
    """
    global _active_theme
    resolved = resolve_theme(theme, app)
    load_fonts()
    app.setStyle("Fusion")
    palette = build_palette(resolved)
    app.setPalette(palette)
    font = QFont(FONT_FAMILY)
    font.setPixelSize(13)
    app.setFont(font)
    stylesheet = render_stylesheet(resolved)
    app.setStyleSheet(stylesheet)
    _active_theme = resolved
    if hasattr(app, "_theme_mode"):
        setattr(app, "_theme_mode", theme)
    from pdfsigner.gui import icons as icons_module

    icons_module.refresh_icons()
    return resolved
