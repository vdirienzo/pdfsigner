"""Shared design-system components for the PySide6 GUI."""

from __future__ import annotations

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QLabel, QSizePolicy, QWidget

from pdfsigner.gui import icons


def repolish(widget: QWidget) -> None:
    """Re-apply the active stylesheet after dynamic property changes."""
    style = widget.style()
    if style is not None:
        style.unpolish(widget)
        style.polish(widget)
    widget.update()


class IconLabel(QLabel):
    """A decorative, theme-refreshing icon label.

    Icons are hidden from mouse interaction and are decorative (no accessible
    name) unless ``accessible_name`` is provided. The label keeps a fixed
    square size and re-renders when :func:`pdfsigner.gui.icons.refresh_icons`
    runs after a theme change.
    """

    def __init__(
        self,
        name: str,
        tone: str = "ink",
        size: int = 18,
        parent: QWidget | None = None,
        accessible_name: str = "",
    ) -> None:
        super().__init__(parent)
        self._icon_name = name
        self._tone = tone
        self._size = size
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setContentsMargins(0, 0, 0, 0)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Fixed)
        if accessible_name:
            self.setAccessibleName(accessible_name)
        rendered = icons.pixmap(name, tone=tone, size=size)
        self.setFixedSize(size, size)
        self.setPixmap(rendered)
        icons._register_listener(self._refresh)

    def set_icon(self, name: str, tone: str = "ink", size: int = 18) -> None:
        """Replace the displayed icon, tone and/or size."""
        rendered = icons.pixmap(name, tone=tone, size=size)
        self._icon_name = name
        self._tone = tone
        self._size = size
        self.setFixedSize(size, size)
        self.setPixmap(rendered)

    def _refresh(self) -> None:
        rendered = icons.pixmap(self._icon_name, tone=self._tone, size=self._size)
        self.setPixmap(rendered)
