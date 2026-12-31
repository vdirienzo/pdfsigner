"""Small design-system primitives shared by the PySide6 GUI.

Keeps visual language consistent across the main workspace and dialogs:
dialog headers, keycap chips, brand mark helpers, elevation and transient
toasts. No core logic lives here.
"""

from __future__ import annotations

from pathlib import Path

from loguru import logger
from PySide6.QtCore import (
    QEasingCurve,
    QEvent,
    QObject,
    QPoint,
    QPropertyAnimation,
    QRect,
    Qt,
    QTimer,
)
from PySide6.QtGui import QColor, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QComboBox,
    QFrame,
    QGraphicsDropShadowEffect,
    QGraphicsOpacityEffect,
    QHBoxLayout,
    QLabel,
    QVBoxLayout,
    QWidget,
)

from pdfsigner.gui import theme

RESOURCES_DIR = Path(__file__).resolve().parent.parent / "resources"

# Popup sizing constants shared by every QComboBox in the application.
COMBO_POPUP_MAX_VISIBLE_ITEMS = 15
_COMBO_POPUP_SCREEN_MARGIN = 24
_COMBO_POPUP_ITEM_PADDING = 16
_COMBO_POPUP_SAFETY_MARGIN = 8
_COMBO_POPUP_MIN_WIDTH = 120
_COMBO_POPUP_SIZER_ATTR = "_combo_popup_sizer"


def brand_pixmap(size: int = 40) -> QPixmap:
    """Return the application mark scaled crisply for headers."""
    icon_path = RESOURCES_DIR / "icon.png"
    pixmap = QPixmap(str(icon_path))
    if pixmap.isNull():
        return pixmap
    return pixmap.scaled(
        size,
        size,
        Qt.AspectRatioMode.KeepAspectRatio,
        Qt.TransformationMode.SmoothTransformation,
    )


def apply_shadow(
    widget: QWidget,
    *,
    blur: int = 34,
    y_offset: int = 8,
    alpha: int = 34,
) -> QGraphicsDropShadowEffect:
    """Attach a soft, low-contrast elevation to an elevated surface."""
    effect = QGraphicsDropShadowEffect(widget)
    effect.setBlurRadius(blur)
    effect.setOffset(0, y_offset)
    shadow_color = QColor(theme.current_tokens()["ink"])
    shadow_color.setAlpha(alpha)
    effect.setColor(shadow_color)
    widget.setGraphicsEffect(effect)
    return effect


def _available_popup_width(combo: QComboBox) -> int | None:
    """Return the usable width of the screen containing ``combo``."""
    screen = None
    try:
        screen = combo.screen()
    except Exception:  # pragma: no cover - platform dependent
        screen = None
    if screen is None:
        app = QApplication.instance()
        if isinstance(app, QApplication):
            screen = app.primaryScreen()
    if screen is None:
        return None
    try:
        width = int(screen.availableGeometry().width())
    except Exception:  # pragma: no cover - platform dependent
        return None
    return width if width > 0 else None


def _combo_popup_chrome_width(combo: QComboBox, view: QAbstractItemView) -> int:
    """Horizontal chrome needed around the widest item label."""
    scrollbar_width = 0
    scrollbar = view.verticalScrollBar()
    if scrollbar is not None:
        scrollbar_width = max(12, int(scrollbar.sizeHint().width()))
    frame_width = max(0, int(view.frameWidth())) * 2
    return frame_width + _COMBO_POPUP_ITEM_PADDING + _COMBO_POPUP_SAFETY_MARGIN + scrollbar_width


def _widest_combo_label(combo: QComboBox, view: QAbstractItemView) -> int:
    """Measure the widest item label with both combo and view metrics."""
    view_metrics = view.fontMetrics()
    combo_metrics = combo.fontMetrics()
    widest = 0
    icon_extra = 0
    icon_size = combo.iconSize()
    for index in range(combo.count()):
        text = combo.itemText(index)
        if text:
            widest = max(
                widest,
                int(view_metrics.horizontalAdvance(text)),
                int(combo_metrics.horizontalAdvance(text)),
            )
        if not combo.itemIcon(index).isNull():
            icon_extra = max(icon_extra, int(icon_size.width()) + 6)
    return widest + icon_extra


def _combo_popup_content_height(combo: QComboBox, view: QAbstractItemView) -> int:
    """Height needed by the item view to show every visible row in full."""
    count = combo.count()
    if count <= 0:
        return 0
    visible = max(1, min(count, COMBO_POPUP_MAX_VISIBLE_ITEMS))
    row_heights: list[int] = []
    for index in range(count):
        height = int(view.sizeHintForRow(index))
        if height > 0:
            row_heights.append(height)
    if not row_heights:
        return 0
    spacing = max(0, int(view.spacing()))
    content = max(row_heights) * visible + spacing * max(0, visible - 1)
    return content + 2 * max(0, int(view.frameWidth()))


def _popup_window_for_view(view: QAbstractItemView) -> QWidget | None:
    """Return the QComboBoxPrivateContainer hosting ``view``, if any."""
    window = view.window()
    if window is None or window is view:
        return None
    if isinstance(window.parentWidget(), QComboBox):
        return window
    return None


def _combo_for_view(view: QAbstractItemView) -> QComboBox | None:
    """Resolve the combo box owning a popup item view."""
    window = view.window()
    parent = window.parentWidget() if window is not None else None
    if isinstance(parent, QComboBox):
        return parent
    parent = view.parentWidget()
    if isinstance(parent, QComboBox):
        return parent
    return None


def _combo_for_popup_window(window: QWidget) -> QComboBox | None:
    """Resolve the combo whose popup container is ``window``."""
    parent = window.parentWidget()
    if not isinstance(parent, QComboBox):
        return None
    view = parent.view()
    if view is not None and view.window() is window:
        return parent
    return None


def prepare_combo_popup(combo: QComboBox) -> None:
    """Size a combo box popup so full item labels are shown without elision.

    Computes the needed width from ``view().sizeHintForColumn(0)`` plus the
    measured label widths and item-view chrome, caps it to the available
    screen width, and applies the settings only when they change.
    """
    view = combo.view()
    if view is None:
        return

    size_hint_width = int(view.sizeHintForColumn(0))
    if size_hint_width < 0:
        size_hint_width = 0
    label_width = _widest_combo_label(combo, view)
    chrome = _combo_popup_chrome_width(combo, view)
    needed = max(size_hint_width, label_width + chrome if label_width else 0)

    available_width = _available_popup_width(combo)
    if available_width is not None:
        max_width = max(
            _COMBO_POPUP_MIN_WIDTH,
            available_width - 2 * _COMBO_POPUP_SCREEN_MARGIN,
        )
        needed = min(needed, max_width)
    needed = max(0, needed)

    if view.textElideMode() != Qt.TextElideMode.ElideNone:
        view.setTextElideMode(Qt.TextElideMode.ElideNone)
    if view.horizontalScrollBarPolicy() != Qt.ScrollBarPolicy.ScrollBarAsNeeded:
        view.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
    if view.minimumWidth() != needed:
        view.setMinimumWidth(needed)
    needed_height = _combo_popup_content_height(combo, view)
    if view.minimumHeight() != needed_height:
        view.setMinimumHeight(needed_height)

    count = combo.count()
    visible = max(1, min(count, COMBO_POPUP_MAX_VISIBLE_ITEMS)) if count > 0 else 1
    if combo.maxVisibleItems() != visible:
        combo.setMaxVisibleItems(visible)

    popup_window = _popup_window_for_view(view)
    if popup_window is not None and popup_window.minimumWidth() != needed:
        popup_window.setMinimumWidth(needed)


def _clamp_popup_to_screen(combo: QComboBox, popup: QWidget) -> None:
    """Keep a (possibly widened) popup inside the available screen area."""
    screen = None
    try:
        screen = popup.screen() or combo.screen()
    except Exception:  # pragma: no cover - platform dependent
        screen = None
    if screen is None:
        return
    available = screen.availableGeometry()
    rect = popup.geometry()
    if rect.width() <= available.width():
        if rect.x() < available.left():
            x = available.left()
        elif rect.x() + rect.width() > available.left() + available.width():
            x = max(available.left(), available.left() + available.width() - rect.width())
        else:
            x = rect.x()
    else:
        x = available.left()
    if rect.height() <= available.height():
        if rect.y() < available.top():
            y = available.top()
        elif rect.y() + rect.height() > available.top() + available.height():
            y = max(available.top(), available.top() + available.height() - rect.height())
        else:
            y = rect.y()
    else:
        y = available.top()
    if x != rect.x() or y != rect.y():
        popup.move(x, y)


def _fit_popup_window(combo: QComboBox) -> None:
    """Apply prepared sizing to the live popup container and keep it on-screen."""
    prepare_combo_popup(combo)
    view = combo.view()
    if view is None:
        return
    popup = _popup_window_for_view(view)
    if popup is None:
        return
    target = view.minimumWidth()
    if popup.minimumWidth() != target:
        popup.setMinimumWidth(target)
    if combo.count() > 0 and combo.count() <= combo.maxVisibleItems():
        scrollbar = view.verticalScrollBar()
        if scrollbar is not None and scrollbar.value() != 0:
            scrollbar.setValue(0)
    _clamp_popup_to_screen(combo, popup)


class ComboPopupSizer(QObject):
    """Application-wide event filter that prepares combo popups before opening."""

    _TRIGGER_EVENTS = frozenset(
        {
            QEvent.Type.Enter,
            QEvent.Type.FocusIn,
            QEvent.Type.MouseButtonPress,
            QEvent.Type.Wheel,
            QEvent.Type.KeyPress,
        }
    )

    def __init__(self, app: QApplication) -> None:
        super().__init__(app)
        self._app = app
        self._installed = False
        self.install()

    def app(self) -> QApplication:
        """Return the application this filter is attached to."""
        return self._app

    def is_installed(self) -> bool:
        """Return whether the filter is currently installed on the app."""
        return self._installed

    def install(self) -> None:
        """Install the filter on the application (idempotent)."""
        if self._installed:
            return
        self._app.installEventFilter(self)
        self._installed = True

    def uninstall(self) -> None:
        """Remove the filter from the application (idempotent)."""
        if not self._installed:
            return
        try:
            self._app.removeEventFilter(self)
        finally:
            self._installed = False

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:  # noqa: N802 - Qt override
        """Prepare combos before popups open and fit the popup window."""
        try:
            event_type = event.type()
            if event_type in self._TRIGGER_EVENTS:
                if isinstance(watched, QComboBox):
                    prepare_combo_popup(watched)
                return False
            if event_type == QEvent.Type.Show:
                if isinstance(watched, QAbstractItemView):
                    combo = _combo_for_view(watched)
                    if combo is not None:
                        _fit_popup_window(combo)
                elif isinstance(watched, QWidget):
                    combo = _combo_for_popup_window(watched)
                    if combo is not None:
                        _fit_popup_window(combo)
        except Exception as exc:  # pragma: no cover - defensive event filter
            logger.debug(f"Combo popup sizer ignored an event: {exc}")
        return False


def install_combo_popup_sizer(app: QApplication) -> ComboPopupSizer | None:
    """Install the shared combo popup sizer once per ``QApplication``."""
    try:
        existing = getattr(app, _COMBO_POPUP_SIZER_ATTR, None)
        if (
            isinstance(existing, ComboPopupSizer)
            and existing.is_installed()
            and existing.app() is app
        ):
            return existing
        sizer = ComboPopupSizer(app)
        setattr(app, _COMBO_POPUP_SIZER_ATTR, sizer)
        return sizer
    except Exception as exc:
        logger.debug(f"Could not install combo popup sizer: {exc}")
        return None


class DialogHeader(QWidget):
    """Consistent title + supporting sentence at the top of dialogs."""

    def __init__(
        self,
        title: str,
        subtitle: str = "",
        parent: QWidget | None = None,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("dialogHeader")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(3)

        self.title_label = QLabel(title, self)
        self.title_label.setObjectName("dialogTitle")
        self.title_label.setWordWrap(True)
        layout.addWidget(self.title_label)

        self.subtitle_label = QLabel(subtitle, self)
        self.subtitle_label.setObjectName("caption")
        self.subtitle_label.setWordWrap(True)
        self.subtitle_label.setVisible(bool(subtitle))
        layout.addWidget(self.subtitle_label)


class KeyCap(QLabel):
    """Compact keycap chip used for keyboard shortcuts."""

    def __init__(self, text: str, parent: QWidget | None = None) -> None:
        super().__init__(text, parent)
        self.setObjectName("keyCap")
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.setProperty("keycap", True)


class Toast(QFrame):
    """Transient inline notification anchored at the bottom of the workspace."""

    def __init__(
        self,
        parent: QWidget,
        *,
        tone: str = "info",
        timeout_ms: int = 3200,
    ) -> None:
        super().__init__(parent)
        self.setObjectName("toast")
        self.setProperty("tone", tone)
        self.setAttribute(Qt.WidgetAttribute.WA_TransparentForMouseEvents, True)
        self.setVisible(False)
        self._timeout_ms = timeout_ms

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 10, 16, 10)
        layout.setSpacing(10)

        self.dot = QLabel(self)
        self.dot.setObjectName("toastDot")
        self.dot.setFixedSize(8, 8)
        self.dot.setProperty("tone", tone)
        layout.addWidget(self.dot, 0, Qt.AlignmentFlag.AlignVCenter)

        self.message_label = QLabel(self)
        self.message_label.setObjectName("toastLabel")
        self.message_label.setWordWrap(True)
        self.message_label.setMaximumWidth(520)
        layout.addWidget(self.message_label, 1)

        self._opacity = QGraphicsOpacityEffect(self)
        self._opacity.setOpacity(0.0)
        self.setGraphicsEffect(self._opacity)
        self._anim = QPropertyAnimation(self._opacity, b"opacity", self)
        self._anim.setDuration(150)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.finished.connect(self._on_animation_finished)
        self._hide_timer = QTimer(self)
        self._hide_timer.setSingleShot(True)
        self._hide_timer.timeout.connect(self._fade_out)
        self._fading = False

    # -- Public API -----------------------------------------------------

    def show_message(
        self,
        text: str,
        *,
        tone: str = "info",
        timeout_ms: int | None = None,
    ) -> None:
        """Show a short message with a tone-colored dot and fade-in."""
        self._hide_timer.stop()
        self._anim.stop()
        self._fading = False
        self.message_label.setText(text)
        self.setProperty("tone", tone)
        self.dot.setProperty("tone", tone)
        for widget in (self, self.dot):
            style = widget.style()
            if style is not None:
                style.unpolish(widget)
                style.polish(widget)
            widget.update()
        self.adjustSize()
        self.reposition()
        self.setVisible(True)
        self.raise_()
        self._anim.setStartValue(0.0)
        self._anim.setEndValue(1.0)
        self._anim.start()
        self._hide_timer.start(timeout_ms if timeout_ms is not None else self._timeout_ms)

    def reposition(self) -> None:
        """Keep the toast centered above the bottom edge of its parent."""
        parent = self.parentWidget()
        if parent is None:
            return
        rect: QRect = parent.rect()
        margin = 22
        x = max(margin, (rect.width() - self.width()) // 2)
        y = max(margin, rect.height() - self.height() - margin)
        self.move(QPoint(x, y))

    # -- Internals ------------------------------------------------------

    def _fade_out(self) -> None:
        self._fading = True
        self._anim.stop()
        self._anim.setStartValue(self._opacity.opacity())
        self._anim.setEndValue(0.0)
        self._anim.start()

    def _on_animation_finished(self) -> None:
        if self._fading:
            self._fading = False
            self.setVisible(False)
