"""Theme-aware SVG icon registry for the PySide6 GUI.

Icons are 24x24 stroke SVG templates with a ``{color}`` placeholder.  Colors
come from the active :mod:`pdfsigner.gui.theme` tokens (never hard-coded in
widget code).  Rendered pixmaps are cached by ``(name, resolved color, size,
device pixel ratio)`` and an explicit device pixel ratio of 2.0 keeps icons
crisp on HiDPI displays.

Widgets and actions bound with :func:`apply_icon` are tracked through weak
references (without keeping them alive) so :func:`refresh_icons` can re-render
them after a theme switch.
"""

from __future__ import annotations

import weakref
from collections.abc import Callable
from pathlib import Path
from typing import Any

import shiboken6
from PySide6.QtCore import QByteArray, QRectF, QSize, Qt
from PySide6.QtGui import QAction, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import QAbstractButton

from pdfsigner.gui import theme

ICONS_DIR: Path = theme.ICONS_DIR
DEVICE_PIXEL_RATIO = 2.0

_TONE_KEYS: dict[str, str] = {
    "ink": "ink",
    "muted": "muted",
    "faint": "faint",
    "accent": "accent",
    "on_accent": "accent_text",
    "success": "success",
    "warning": "warning",
    "error": "error",
    "info": "info",
}

_pixmap_cache: dict[tuple[str, str, int, float], QPixmap] = {}
_icon_cache: dict[tuple[str, str, int, float], QIcon] = {}
# id(target) -> (weakref, name, tone, size)
_registry: dict[int, tuple[weakref.ReferenceType[Any], str, str, int]] = {}
_listeners: list[weakref.WeakMethod[Callable[[], None]]] = []


def available_icons() -> tuple[str, ...]:
    """Return sorted names of all bundled icon templates."""
    if not ICONS_DIR.is_dir():
        return ()
    return tuple(sorted(path.stem for path in ICONS_DIR.glob("*.svg") if path.is_file()))


def _icon_path(name: str) -> Path:
    if not isinstance(name, str) or name not in available_icons():
        raise KeyError(name)
    return ICONS_DIR / f"{name}.svg"


def _resolve_tone(tone: str) -> str:
    token_key = _TONE_KEYS.get(tone)
    if token_key is None:
        raise KeyError(tone)
    return theme.current_tokens()[token_key]


def pixmap(name: str, tone: str = "ink", size: int = 18) -> QPixmap:
    """Render an icon to a transparent QPixmap at 2x device pixel ratio."""
    if not isinstance(size, int) or size <= 0:
        raise ValueError(f"Icon size must be a positive integer, got {size!r}")
    path = _icon_path(name)
    color = _resolve_tone(tone)
    cache_key = (name, color, size, DEVICE_PIXEL_RATIO)
    cached = _pixmap_cache.get(cache_key)
    if cached is not None:
        return cached

    template = path.read_text(encoding="utf-8")
    svg = template.replace("{color}", color)
    renderer = QSvgRenderer(QByteArray(svg.encode("utf-8")))
    if not renderer.isValid():
        raise ValueError(f"Invalid SVG icon template: {path.name}")

    physical = max(1, int(round(size * DEVICE_PIXEL_RATIO)))
    result = QPixmap(physical, physical)
    result.fill(Qt.GlobalColor.transparent)
    result.setDevicePixelRatio(DEVICE_PIXEL_RATIO)
    painter = QPainter(result)
    try:
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        painter.setRenderHint(QPainter.RenderHint.SmoothPixmapTransform, True)
        renderer.render(painter, QRectF(0.0, 0.0, float(size), float(size)))
    finally:
        painter.end()
    _pixmap_cache[cache_key] = result
    return result


def icon(name: str, tone: str = "ink", size: int = 18) -> QIcon:
    """Return a themed QIcon for ``name``; unknown names raise KeyError."""
    color = _resolve_tone(tone)
    cache_key = (name, color, size, DEVICE_PIXEL_RATIO)
    cached = _icon_cache.get(cache_key)
    if cached is not None:
        return cached
    pixmap(name, tone=tone, size=size)
    result = QIcon(_pixmap_cache[cache_key])
    if result.isNull():
        raise ValueError(f"Could not render icon: {name}")
    _icon_cache[cache_key] = result
    return result


def clear_cache() -> None:
    """Drop cached rendered pixmaps/icons (for example after changing assets)."""
    _pixmap_cache.clear()
    _icon_cache.clear()


def _apply_to_target(target: object, name: str, tone: str, size: int) -> None:
    if isinstance(target, (QAbstractButton, QAction)) and not shiboken6.isValid(target):
        raise RuntimeError("Underlying Qt object was already destroyed")
    qicon = icon(name, tone=tone, size=size)
    if isinstance(target, QAbstractButton):
        target.setIcon(qicon)
        target.setIconSize(QSize(size, size))
    elif isinstance(target, QAction):
        target.setIcon(qicon)
    else:  # pragma: no cover - guarded by apply_icon
        raise TypeError("target must be a QAbstractButton or QAction")


def apply_icon(
    target: QAbstractButton | QAction,
    name: str,
    tone: str = "ink",
    size: int = 18,
) -> None:
    """Apply a themed icon to a button/tool button or action.

    The binding is weak; :func:`refresh_icons` re-renders bound targets when
    the theme changes without keeping widgets alive.
    """
    if not isinstance(target, (QAbstractButton, QAction)):
        raise TypeError("target must be a QAbstractButton or QAction")
    _apply_to_target(target, name, tone, size)
    target_id = id(target)

    def _cleanup(_dead: object, tid: int = target_id) -> None:
        _registry.pop(tid, None)

    try:
        ref = weakref.ref(target, _cleanup)
    except TypeError:
        return
    _registry[target_id] = (ref, name, tone, size)


def _register_listener(callback: Callable[[], None]) -> None:
    """Register a weak callback invoked by :func:`refresh_icons`."""
    try:
        listener = weakref.WeakMethod(callback)
    except TypeError:
        return
    _listeners.append(listener)


def refresh_icons() -> None:
    """Re-render bound widgets/actions and listeners for the active theme."""
    for target_id, (ref, name, tone, size) in list(_registry.items()):
        target = ref()
        if target is None or not shiboken6.isValid(target):
            _registry.pop(target_id, None)
            continue
        try:
            _apply_to_target(target, name, tone, size)
        except RuntimeError:
            # Underlying C++ object was already destroyed.
            _registry.pop(target_id, None)

    alive: list[weakref.WeakMethod[Callable[[], None]]] = []
    for listener in list(_listeners):
        callback = listener()
        if callback is None:
            continue
        owner = getattr(callback, "__self__", None)
        if owner is not None and not shiboken6.isValid(owner):
            continue
        try:
            callback()
        except RuntimeError:
            continue
        alive.append(listener)
    _listeners[:] = alive
