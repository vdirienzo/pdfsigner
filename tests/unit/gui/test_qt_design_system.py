"""Design-system tests for the "Tinta y sello" GUI foundation.

Covers colour tokens and WCAG contrast, strict QSS token substitution,
typography/assets, the themed SVG icon registry, and shared components.
"""

from __future__ import annotations

import gc
import re
import weakref
from pathlib import Path

import pytest
import shiboken6
from defusedxml import ElementTree
from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QAction, QFont, QImage, QPalette
from PySide6.QtWidgets import (
    QApplication,
    QLabel,
    QPushButton,
    QToolButton,
)

from pdfsigner.gui import components, icons, theme

pytestmark = pytest.mark.gui

GUI_DIR = Path(theme.__file__).resolve().parent
RESOURCES_DIR = GUI_DIR / "resources"
FONTS_DIR = RESOURCES_DIR / "fonts"
ICONS_DIR = RESOURCES_DIR / "icons"
UI_ICONS_DIR = ICONS_DIR / "ui"

REQUIRED_TOKEN_KEYS = {
    "bg",
    "surface",
    "surface_alt",
    "surface_raised",
    "ink",
    "muted",
    "faint",
    "border",
    "border_strong",
    "accent",
    "accent_hover",
    "accent_pressed",
    "accent_text",
    "accent_soft",
    "accent_soft_text",
    "success",
    "success_soft",
    "warning",
    "warning_soft",
    "error",
    "error_soft",
    "info",
    "info_soft",
    "selection",
    "shadow",
    "focus",
}
LEGACY_TOKEN_KEYS = {"surface_sunken", "ink_soft"}

SPEC_LIGHT_TOKENS = {
    "bg": "#F2F5F3",
    "surface": "#FFFFFF",
    "surface_alt": "#E8EFEC",
    "surface_raised": "#FFFFFF",
    "ink": "#0F1C1B",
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
    "shadow": "#1A0F1C1B",
}

SPEC_DARK_TOKENS = {
    "bg": "#0E1516",
    "surface": "#151F21",
    "surface_alt": "#1C282A",
    "surface_raised": "#1A2628",
    "ink": "#E8F0EE",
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
    "shadow": "#66000000",
}

EXPECTED_ICON_NAMES = (
    "add",
    "alert-triangle",
    "arrow-right",
    "certificate",
    "check",
    "chevron-down",
    "chevron-right",
    "chevron-up",
    "clock",
    "copy",
    "download",
    "document",
    "document-check",
    "eye",
    "eye-off",
    "file-text",
    "folder",
    "folder-open",
    "globe",
    "help",
    "info",
    "key",
    "lock",
    "minus",
    "pen",
    "plus",
    "refresh",
    "search",
    "settings",
    "shield",
    "shield-check",
    "trash",
    "user",
    "x",
)

TONES = (
    "ink",
    "muted",
    "faint",
    "accent",
    "on_accent",
    "success",
    "warning",
    "error",
    "info",
)

REQUIRED_QSS_SELECTORS = (
    "QWidget",
    "QMainWindow",
    "QDialog",
    "QPushButton",
    "QPushButton#primaryButton",
    "QPushButton#ghostButton",
    "QPushButton#dangerButton",
    "QToolButton",
    "QToolButton#iconButton",
    "QLineEdit",
    "QComboBox",
    "QComboBox::down-arrow",
    "QSpinBox",
    "QCheckBox",
    "QRadioButton",
    "QPlainTextEdit",
    "QTextEdit",
    "QTextBrowser#helpText",
    "QListWidget",
    "QListView",
    "QTreeWidget",
    "QTableWidget",
    "QHeaderView::section",
    "QTabBar::tab",
    "QTabWidget::pane",
    "QToolBar",
    "QGroupBox",
    "QScrollBar:vertical",
    "QScrollArea",
    "QMenu",
    "QMenuBar",
    "QStatusBar",
    "QToolTip",
    "QProgressBar",
    "QLabel#wordmark",
    "QLabel#pageTitle",
    "QLabel#dialogTitle",
    "QLabel#dialogSubtitle",
    "QLabel#sectionTitle",
    "QLabel#sectionHint",
    "QLabel#caption",
    "QLabel#muted",
    "QLabel#mono",
    "QLabel#errorText",
    "QLabel#fieldLabel",
    "QLabel#settingHelp",
    "QLabel#countChip",
    "QLabel#kbd",
    "QLabel#resultIcon",
    "QLabel#dryRunBadge",
    "QLabel#modeBadge",
    "QLabel#statusBadge",
    "QLabel#templatePreviewLabel",
    'QLabel#statusBadge[status="signed"]',
    'QFrame#jobPanel[status="busy"]',
    'QFrame#banner[status="warning"]',
    'QFrame#signatureCard[status="valid"]',
    "QFrame#card",
    "QFrame#railPanel",
    "QFrame#filePanel",
    "QFrame#actionDock",
    "QFrame#panelHeader",
    "QFrame#fileRow",
    "QFrame#settingRow",
    "QWidget#emptyState",
    "QListWidget#navList",
)

REQUIRED_FOCUS_SELECTORS = (
    "QPushButton:focus",
    "QPushButton#primaryButton:focus",
    "QPushButton#ghostButton:focus",
    "QPushButton#dangerButton:focus",
    "QToolButton:focus",
    "QToolButton#iconButton:focus",
    "QLineEdit:focus",
    "QComboBox:focus",
    "QSpinBox:focus",
    "QDoubleSpinBox:focus",
    "QPlainTextEdit:focus",
    "QTextEdit:focus",
    "QCheckBox:focus",
    "QRadioButton:focus",
    "QListWidget:focus",
    "QListView:focus",
    "QTreeWidget:focus",
    "QTableWidget:focus",
    "QTabBar::tab:focus",
    "QMenuBar::item:focus",
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _contrast_ratio(foreground: str, background: str) -> float:
    def luminance(hex_color: str) -> float:
        value = hex_color.lstrip("#")
        channels = [int(value[index : index + 2], 16) / 255.0 for index in (0, 2, 4)]
        linear = [
            channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4
            for channel in channels
        ]
        return 0.2126 * linear[0] + 0.7152 * linear[1] + 0.0722 * linear[2]

    lighter = max(luminance(foreground), luminance(background))
    darker = min(luminance(foreground), luminance(background))
    return (lighter + 0.05) / (darker + 0.05)


def _rule_block(css: str, selector: str) -> str:
    match = re.search(re.escape(selector) + r"\s*\{([^}]*)\}", css)
    assert match, f"Missing QSS rule for {selector!r}"
    return match.group(1)


def _image_bytes(pixmap) -> bytes:  # type: ignore[no-untyped-def]
    image = pixmap.toImage().convertToFormat(QImage.Format.Format_ARGB32)
    return bytes(image.constBits())


def _pixmap_has_visible_pixels(pixmap) -> bool:  # type: ignore[no-untyped-def]
    assert pixmap is not None and not pixmap.isNull()
    image = pixmap.toImage()
    for y in range(image.height()):
        for x in range(image.width()):
            if image.pixelColor(x, y).alpha() > 0:
                return True
    return False


@pytest.fixture
def restore_theme(qapp: QApplication):
    original_palette = QPalette(qapp.palette())
    original_stylesheet = qapp.styleSheet()
    original_font = QFont(qapp.font())
    try:
        yield
    finally:
        qapp.setPalette(original_palette)
        qapp.setStyleSheet(original_stylesheet)
        qapp.setFont(original_font)
        theme.apply_theme(qapp, "light")


# ---------------------------------------------------------------------------
# 1. Tokens and contrast
# ---------------------------------------------------------------------------


def test_token_sets_have_all_required_and_legacy_keys() -> None:
    for tokens in (theme.LIGHT_TOKENS, theme.DARK_TOKENS):
        assert REQUIRED_TOKEN_KEYS <= set(tokens)
        assert LEGACY_TOKEN_KEYS <= set(tokens)
        for key, value in tokens.items():
            assert re.fullmatch(r"#[0-9A-F]{6}|#[0-9A-F]{8}", value), (key, value)
    assert set(theme.LIGHT_TOKENS) == set(theme.DARK_TOKENS)


def test_token_values_match_spec() -> None:
    for key, expected in SPEC_LIGHT_TOKENS.items():
        assert theme.LIGHT_TOKENS[key] == expected, f"light token {key}"
    for key, expected in SPEC_DARK_TOKENS.items():
        assert theme.DARK_TOKENS[key] == expected, f"dark token {key}"


TEXT_CONTRAST_PAIRS = [
    ("ink", "bg"),
    ("ink", "surface"),
    ("ink", "surface_alt"),
    ("muted", "surface"),
    ("muted", "bg"),
    ("muted", "surface_alt"),
    ("faint", "surface"),
    ("faint", "bg"),
    ("accent", "surface"),
    ("accent", "bg"),
    ("accent_text", "accent"),
    ("accent_text", "accent_hover"),
    ("accent_text", "accent_pressed"),
    ("accent_soft_text", "accent_soft"),
    ("success", "success_soft"),
    ("warning", "warning_soft"),
    ("error", "error_soft"),
    ("info", "info_soft"),
    ("success", "surface"),
    ("warning", "surface"),
    ("error", "surface"),
    ("info", "surface"),
    ("error", "surface_alt"),
    ("ink", "selection"),
]


@pytest.mark.parametrize("theme_name", ["light", "dark"])
@pytest.mark.parametrize(("foreground", "background"), TEXT_CONTRAST_PAIRS)
def test_text_contrast_meets_wcag_aa(
    theme_name: str,
    foreground: str,
    background: str,
) -> None:
    tokens = theme.DARK_TOKENS if theme_name == "dark" else theme.LIGHT_TOKENS
    ratio = _contrast_ratio(tokens[foreground], tokens[background])
    assert ratio >= 4.5, f"{theme_name}: {foreground} on {background} = {ratio:.2f}"


@pytest.mark.parametrize("theme_name", ["light", "dark"])
def test_semantic_contrast_on_soft_backgrounds(theme_name: str) -> None:
    tokens = theme.DARK_TOKENS if theme_name == "dark" else theme.LIGHT_TOKENS
    minimum = 5.8 if theme_name == "dark" else 4.5
    for name in ("success", "warning", "error", "info"):
        ratio = _contrast_ratio(tokens[name], tokens[f"{name}_soft"])
        assert ratio >= minimum, f"{theme_name}: {name} on {name}_soft = {ratio:.2f}"


@pytest.mark.parametrize("theme_name", ["light", "dark"])
@pytest.mark.parametrize(
    ("foreground", "background"),
    [("border_strong", "surface"), ("border_strong", "bg")],
)
def test_control_boundary_contrast(
    theme_name: str,
    foreground: str,
    background: str,
) -> None:
    tokens = theme.DARK_TOKENS if theme_name == "dark" else theme.LIGHT_TOKENS
    ratio = _contrast_ratio(tokens[foreground], tokens[background])
    assert ratio >= 3.0, f"{theme_name}: {foreground} on {background} = {ratio:.2f}"


@pytest.mark.parametrize("theme_name", ["light", "dark"])
def test_large_text_and_focus_contrast(theme_name: str) -> None:
    tokens = theme.DARK_TOKENS if theme_name == "dark" else theme.LIGHT_TOKENS
    assert _contrast_ratio(tokens["focus"], tokens["surface"]) >= 3.0
    assert _contrast_ratio(tokens["ink"], tokens["surface"]) >= 3.0


def test_font_spacing_and_radius_constants() -> None:
    assert theme.FONT_FAMILY == "IBM Plex Sans"
    assert theme.FONT_SERIF_FAMILY == "IBM Plex Serif"
    assert theme.FONT_MONO_FAMILY == "IBM Plex Mono"
    assert theme.SPACE == {"xs": 4, "sm": 8, "md": 12, "lg": 16, "xl": 24}
    assert theme.RADIUS == {"sm": 6, "md": 10, "lg": 14}


def test_current_tokens_defaults_light_and_tracks_active_theme(
    qapp: QApplication,
    monkeypatch: pytest.MonkeyPatch,
    restore_theme: object,
) -> None:
    monkeypatch.setattr(theme, "_active_theme", None)
    assert theme.current_tokens() == theme.LIGHT_TOKENS
    returned = theme.current_tokens()
    returned["bg"] = "#000000"
    assert theme.current_tokens()["bg"] == theme.LIGHT_TOKENS["bg"]

    theme.apply_theme(qapp, "dark")
    assert theme.current_tokens() == theme.DARK_TOKENS
    theme.apply_theme(qapp, "light")
    assert theme.current_tokens() == theme.LIGHT_TOKENS


# ---------------------------------------------------------------------------
# 2. Stylesheet rendering
# ---------------------------------------------------------------------------


def test_render_stylesheet_strict_unknown_token_raises_value_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    path = tmp_path / "bad.qss"
    path.write_text("QWidget { color: $not_a_real_token; }\n", encoding="utf-8")
    monkeypatch.setattr(theme, "STYLESHEET_PATH", path)
    with pytest.raises(ValueError, match="not_a_real_token"):
        theme.render_stylesheet("light")


def test_render_stylesheet_missing_file_returns_empty(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(theme, "STYLESHEET_PATH", tmp_path / "missing.qss")
    assert theme.render_stylesheet("light") == ""
    assert theme.render_stylesheet("dark") == ""


@pytest.mark.parametrize("theme_name", ["light", "dark"])
def test_rendered_stylesheet_is_clean_and_tokenized(theme_name: str) -> None:
    css = theme.render_stylesheet(theme_name)
    assert len(css) > 2000
    assert not re.search(r"\$[A-Za-z_][A-Za-z0-9_]*", css)
    source = Path(theme.STYLESHEET_PATH).read_text(encoding="utf-8")
    assert not re.search(r"#[0-9A-Fa-f]{3,8}\b", source), "hex color in QSS template"
    assert "rgb(" not in source.lower()
    assert "outline: none" not in css.lower()
    assert "outline:none" not in css.lower()
    assert not re.search(r"(^|[,}\s])\*\s*\{", source)


@pytest.mark.parametrize("theme_name", ["light", "dark"])
def test_stylesheet_has_required_vocabulary_and_focus(theme_name: str) -> None:
    css = theme.render_stylesheet(theme_name)
    for selector in REQUIRED_QSS_SELECTORS:
        assert selector in css, f"Missing selector {selector!r}"
    for selector in REQUIRED_FOCUS_SELECTORS:
        assert selector in css, f"Missing focus selector {selector!r}"
    assert css.count(":focus") >= len(REQUIRED_FOCUS_SELECTORS)


@pytest.mark.parametrize("theme_name", ["light", "dark"])
def test_stylesheet_injects_theme_icon_paths(theme_name: str) -> None:
    css = theme.render_stylesheet(theme_name)
    expected = {
        "check": UI_ICONS_DIR / f"check-{theme_name}.svg",
        "chevron": UI_ICONS_DIR / f"chevron-{theme_name}.svg",
        "radio": UI_ICONS_DIR / f"radio-{theme_name}.svg",
    }
    urls = re.findall(r'url\(\s*["\']?([^"\')]+?)["\']?\s*\)', css)
    assert urls
    for url in urls:
        path = Path(url)
        assert path.is_absolute(), url
        assert path.is_file(), f"QSS references missing asset: {url}"
    for label, path in expected.items():
        assert path.resolve().as_posix() in css, f"{label} icon not injected"
    for url in urls:
        assert Path(url).suffix == ".svg"
        assert Path(url).resolve().parent == UI_ICONS_DIR.resolve()


@pytest.mark.parametrize("theme_name", ["light", "dark"])
def test_stylesheet_typography_scale_and_radii(theme_name: str) -> None:
    css = theme.render_stylesheet(theme_name)
    sizes = [float(size) for size in re.findall(r"font-size:\s*([0-9.]+)px", css)]
    assert sizes
    assert min(sizes) >= 12.0

    wordmark = _rule_block(css, "QLabel#wordmark")
    assert "font-size: 26px" in wordmark
    assert theme.FONT_SERIF_FAMILY in wordmark
    page_title = _rule_block(css, "QLabel#pageTitle")
    assert "font-size: 22px" in page_title
    assert theme.FONT_SERIF_FAMILY in page_title
    dialog_title = _rule_block(css, "QLabel#dialogTitle")
    assert "font-size: 18px" in dialog_title
    assert theme.FONT_SERIF_FAMILY in dialog_title
    section_title = _rule_block(css, "QLabel#sectionTitle")
    assert "font-size: 15px" in section_title
    assert "font-size: 13px" in _rule_block(css, "QWidget")
    assert "font-size: 12px" in _rule_block(css, "QLabel#caption")
    assert theme.FONT_MONO_FAMILY in _rule_block(css, "QLabel#mono")

    radii = set(re.findall(r"border-radius:\s*([0-9]+)px", css))
    assert radii <= {"6", "10", "14"}, f"Unexpected radii: {sorted(radii)}"


# ---------------------------------------------------------------------------
# 3. Fonts
# ---------------------------------------------------------------------------


def test_bundled_font_assets_exist() -> None:
    expected = {
        "IBMPlexSans-Regular.ttf",
        "IBMPlexSans-Medium.ttf",
        "IBMPlexSans-SemiBold.ttf",
        "IBMPlexSerif-SemiBold.ttf",
        "IBMPlexMono-Regular.ttf",
        "OFL.txt",
        "README.md",
    }
    assert FONTS_DIR.is_dir()
    assert expected <= {path.name for path in FONTS_DIR.iterdir()}
    for name in expected:
        path = FONTS_DIR / name
        assert path.is_file()
        assert path.stat().st_size > 100
    for path in FONTS_DIR.glob("*.ttf"):
        assert path.read_bytes()[:4] == b"\x00\x01\x00\x00", path.name
    license_text = (FONTS_DIR / "OFL.txt").read_text(encoding="utf-8")
    assert "SIL Open Font License" in license_text
    readme = (FONTS_DIR / "README.md").read_text(encoding="utf-8")
    assert "raw.githubusercontent.com" in readme


def test_load_fonts_registers_ibm_plex_families_idempotently(qapp: QApplication) -> None:
    first = theme.load_fonts()
    second = theme.load_fonts()
    assert first == second
    assert first
    joined = " | ".join(first)
    for family in ("IBM Plex Sans", "IBM Plex Serif", "IBM Plex Mono"):
        assert family in joined


def test_load_fonts_tolerates_missing_directory(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(theme, "FONTS_DIR", tmp_path / "missing-fonts")
    assert theme.load_fonts() == ()


# ---------------------------------------------------------------------------
# 4. Icons
# ---------------------------------------------------------------------------


def test_icon_svg_assets_exist_and_are_valid() -> None:
    assert icons.available_icons() == tuple(sorted(EXPECTED_ICON_NAMES))
    for name in EXPECTED_ICON_NAMES:
        path = ICONS_DIR / f"{name}.svg"
        assert path.is_file(), f"missing icon {name}"
        source = path.read_text(encoding="utf-8")
        assert 'viewBox="0 0 24 24"' in source
        assert "{color}" in source
        assert "currentColor" not in source
        ElementTree.fromstring(source)
    ui_assets = {
        f"{kind}-{theme_name}.svg"
        for kind in ("check", "chevron", "chevron-up", "radio")
        for theme_name in ("light", "dark")
    }
    assert ui_assets <= {path.name for path in UI_ICONS_DIR.glob("*.svg")}
    for path in UI_ICONS_DIR.glob("*.svg"):
        ElementTree.fromstring(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("theme_name", ["light", "dark"])
@pytest.mark.parametrize("name", EXPECTED_ICON_NAMES)
def test_every_icon_renders_in_both_themes(
    qapp: QApplication,
    restore_theme: object,
    theme_name: str,
    name: str,
) -> None:
    theme.apply_theme(qapp, theme_name)
    icon = icons.icon(name, tone="ink", size=18)
    assert not icon.isNull()
    pixmap = icons.pixmap(name, tone="ink", size=18)
    assert pixmap.devicePixelRatio() == pytest.approx(2.0)
    assert (pixmap.width(), pixmap.height()) == (36, 36)
    assert _pixmap_has_visible_pixels(pixmap)


@pytest.mark.parametrize("tone", TONES)
def test_all_tones_render(
    qapp: QApplication,
    restore_theme: object,
    tone: str,
) -> None:
    theme.apply_theme(qapp, "light")
    icon = icons.icon("shield", tone=tone, size=20)
    assert not icon.isNull()
    assert _pixmap_has_visible_pixels(icons.pixmap("shield", tone=tone, size=20))


def test_icon_unknown_name_and_tone_raise_key_error(qapp: QApplication) -> None:
    with pytest.raises(KeyError):
        icons.icon("does-not-exist")
    with pytest.raises(KeyError):
        icons.pixmap("does-not-exist")
    with pytest.raises(KeyError):
        icons.icon("check", tone="not-a-tone")


def test_icon_cache_clears(qapp: QApplication, restore_theme: object) -> None:
    theme.apply_theme(qapp, "light")
    first = _image_bytes(icons.pixmap("check", tone="ink", size=18))
    icons.clear_cache()
    second = _image_bytes(icons.pixmap("check", tone="ink", size=18))
    assert first == second


def test_apply_icon_refreshes_on_theme_change(
    qapp: QApplication,
    restore_theme: object,
) -> None:
    theme.apply_theme(qapp, "light")
    button = QPushButton("Open")
    tool = QToolButton()
    action = QAction("Search")
    icons.apply_icon(button, "folder", tone="ink", size=18)
    icons.apply_icon(tool, "search", tone="accent", size=18)
    icons.apply_icon(action, "check", tone="success", size=18)
    assert not button.icon().isNull()
    assert not tool.icon().isNull()
    assert not action.icon().isNull()
    assert button.iconSize() == QSize(18, 18)

    before_button = _image_bytes(button.icon().pixmap(18, 18))
    before_tool = _image_bytes(tool.icon().pixmap(18, 18))
    before_action = _image_bytes(action.icon().pixmap(18, 18))

    theme.apply_theme(qapp, "dark")
    icons.refresh_icons()

    assert _image_bytes(button.icon().pixmap(18, 18)) != before_button
    assert _image_bytes(tool.icon().pixmap(18, 18)) != before_tool
    assert _image_bytes(action.icon().pixmap(18, 18)) != before_action

    theme.apply_theme(qapp, "light")
    assert _image_bytes(button.icon().pixmap(18, 18)) == before_button


def test_apply_icon_rejects_unsupported_target(qapp: QApplication) -> None:
    with pytest.raises(TypeError):
        icons.apply_icon(QLabel("nope"), "check")  # type: ignore[arg-type]


def test_icon_registry_does_not_keep_targets_alive(qapp: QApplication) -> None:
    button = QPushButton("temporary")
    icons.apply_icon(button, "check")
    ref = weakref.ref(button)
    del button
    gc.collect()
    assert ref() is None
    icons.refresh_icons()


def test_refresh_icons_survives_destroyed_target(qapp: QApplication) -> None:
    button = QPushButton("temporary")
    icons.apply_icon(button, "check")
    # Destroy only this C++ object; flushing every deferred delete globally
    # would also flush unrelated widgets left queued by earlier tests.
    shiboken6.delete(button)
    assert not shiboken6.isValid(button)
    icons.refresh_icons()


# ---------------------------------------------------------------------------
# 5. Components
# ---------------------------------------------------------------------------


def test_icon_label_renders_and_refreshes(
    qapp: QApplication,
    restore_theme: object,
) -> None:
    theme.apply_theme(qapp, "light")
    label = components.IconLabel(
        "shield",
        tone="success",
        size=20,
        accessible_name="Protected",
    )
    try:
        assert label.width() == 20
        assert label.height() == 20
        assert label.testAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents)
        assert label.focusPolicy() == Qt.FocusPolicy.NoFocus
        assert label.accessibleName() == "Protected"
        pixmap = label.pixmap()
        assert not pixmap.isNull()
        assert _pixmap_has_visible_pixels(pixmap)
        before = _image_bytes(pixmap)

        theme.apply_theme(qapp, "dark")
        after = _image_bytes(label.pixmap())
        assert after != before

        label.set_icon("trash", tone="error", size=16)
        assert label.width() == 16
        assert label.height() == 16
        assert not label.pixmap().isNull()
    finally:
        label.deleteLater()


def test_icon_label_is_decorative_by_default(qapp: QApplication) -> None:
    label = components.IconLabel("info")
    try:
        assert label.accessibleName() == ""
        assert not label.pixmap().isNull()
    finally:
        label.deleteLater()


def test_icon_label_unknown_icon_raises(qapp: QApplication) -> None:
    with pytest.raises(KeyError):
        components.IconLabel("not-an-icon")
    label = components.IconLabel("check")
    try:
        with pytest.raises(KeyError):
            label.set_icon("not-an-icon")
    finally:
        label.deleteLater()


def test_repolish_applies_dynamic_property_styles(
    qapp: QApplication,
    restore_theme: object,
) -> None:
    theme.apply_theme(qapp, "light")
    label = QLabel("Ready")
    label.setObjectName("statusBadge")
    label.setProperty("status", "pending")
    label.resize(140, 36)
    label.show()
    qapp.processEvents()
    try:
        assert components.repolish(label) is None
        pending = _image_bytes(label.grab())
        label.setProperty("status", "signed")
        components.repolish(label)
        qapp.processEvents()
        signed = _image_bytes(label.grab())
        assert pending != signed
    finally:
        label.hide()
        label.deleteLater()


# ---------------------------------------------------------------------------
# 6. Theme application
# ---------------------------------------------------------------------------


def test_apply_theme_sets_font_tokens_stylesheet_and_icons(
    qapp: QApplication,
    restore_theme: object,
) -> None:
    button = QPushButton("Sign")
    icons.apply_icon(button, "pen", tone="ink")
    try:
        assert theme.apply_theme(qapp, "dark") == "dark"
        font = qapp.font()
        assert font.family() == "IBM Plex Sans"
        assert font.pixelSize() == 13
        assert theme.current_tokens()["bg"] == theme.DARK_TOKENS["bg"]
        assert qapp.styleSheet() == theme.render_stylesheet("dark")
        dark_icon = _image_bytes(button.icon().pixmap(18, 18))

        assert theme.apply_theme(qapp, "light") == "light"
        assert theme.current_tokens()["bg"] == theme.LIGHT_TOKENS["bg"]
        assert _image_bytes(button.icon().pixmap(18, 18)) != dark_icon
    finally:
        button.deleteLater()
