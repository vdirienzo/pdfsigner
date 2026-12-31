"""Dialog for choosing a custom visible-signature position on a PDF page."""

from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from threading import Thread

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Adw, GdkPixbuf, GLib, Gtk
from loguru import logger

from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.signature import get_builtin_templates_dir, load_template, render_preview
from pdfsigner.gui.a11y import set_accessible, set_accessible_description
from pdfsigner.i18n import _
from pdfsigner.ui.pdf_preview import (
    PdfPreviewError,
    RenderedPage,
    determine_preview_page,
    render_pdf_page,
)
from pdfsigner.ui.widgets.pdf_placement_view import PdfPlacementView


def format_scope_label(file_name: str, file_count: int) -> str:
    """Return the file name and the scope the chosen position applies to."""
    count = max(1, int(file_count))
    if count > 1:
        return _("{} · applies to selected pages in {} files").format(file_name, count)
    return _("{} · applies to selected pages").format(file_name)


def format_position_readout(position: CustomPosition) -> str:
    """Return a human-readable percentage readout for the stamp center."""
    return _("Position: {}% from left, {}% from top").format(
        round(position.x * 100),
        round(position.y * 100),
    )


def format_preview_error(error: PdfPreviewError) -> str:
    """Translate a typed preview failure into a localized inline message."""
    kind = getattr(error, "kind", "")
    if kind == "encrypted":
        return _(
            "This PDF is encrypted and cannot be previewed. Choose a named position to continue."
        )
    if kind == "corrupt":
        return _(
            "This PDF is invalid or corrupt and cannot be previewed. "
            "Choose a named position to continue."
        )
    if kind == "unreadable":
        return _(
            "This PDF file could not be read for preview. Choose a named position to continue."
        )
    if kind == "out_of_range":
        return _("The selected page is not available in this PDF.")
    return _("The PDF preview could not be generated. Choose a named position to continue.")


def create_page_pixbuf(rendered: RenderedPage) -> GdkPixbuf.Pixbuf:
    """Convert rendered page RGB bytes into a GdkPixbuf."""
    return GdkPixbuf.Pixbuf.new_from_bytes(
        GLib.Bytes.new(rendered.samples),
        GdkPixbuf.Colorspace.RGB,
        False,
        8,
        rendered.width_px,
        rendered.height_px,
        rendered.stride,
    )


def create_template_pixbuf(
    template_name: str,
    width_px: int = 240,
) -> GdkPixbuf.Pixbuf | None:
    """Render a template preview as a GdkPixbuf, or return None on failure."""
    if not template_name:
        return None
    try:
        template = load_template(template_name)
        if template is None:
            return None
        image = render_preview(
            template,
            width_px=width_px,
            templates_dir=get_builtin_templates_dir(),
        )
        rgb_image = image.convert("RGB")
        width, height = rgb_image.size
        return GdkPixbuf.Pixbuf.new_from_bytes(
            GLib.Bytes.new(rgb_image.tobytes()),
            GdkPixbuf.Colorspace.RGB,
            False,
            8,
            width,
            height,
            width * 3,
        )
    except Exception as exc:
        logger.debug(f"Could not create template preview for '{template_name}': {exc}")
        return None


class PositionPreviewDialog(Adw.Window):
    """Modal dialog with a lazy, asynchronously rendered PDF placement view."""

    MAX_RENDER_WIDTH = 1200
    MAX_RENDER_HEIGHT = 1600
    TEMPLATE_PREVIEW_WIDTH = 240

    def __init__(
        self,
        parent: Gtk.Window | None,
        pdf_path: Path,
        page_spec: str,
        template_name: str,
        width_mm: float,
        height_mm: float,
        initial_position: CustomPosition | None = None,
        on_apply: Callable[[CustomPosition], None] | None = None,
        on_cancel: Callable[[], None] | None = None,
        file_count: int = 1,
    ) -> None:
        super().__init__(
            title=_("Choose Signature Position"),
            transient_for=parent,
            modal=True,
            default_width=900,
            default_height=700,
        )

        self._pdf_path = Path(pdf_path)
        self._page_spec = page_spec.strip() if isinstance(page_spec, str) else "last"
        if not self._page_spec:
            self._page_spec = "last"
        self._template_name = template_name or ""
        self._width_mm = float(width_mm)
        self._height_mm = float(height_mm)
        self._on_apply = on_apply
        self._on_cancel = on_cancel
        self._file_count = max(1, int(file_count))

        self._initial_position = initial_position or CustomPosition(0.5, 0.5)
        self._position = self._initial_position

        self._state = "idle"
        self._error_message: str | None = None
        self._page_index: int | None = None
        self._total_pages = 0
        self._generation = 0
        self._closed = False
        self._apply_notified = False
        self._cancel_notified = False
        self._template_started = False
        self._template_pixbuf: GdkPixbuf.Pixbuf | None = None

        self._build_ui()

        self._view.set_stamp_size(self._width_mm, self._height_mm)
        self._view.set_position(self._initial_position)
        self._on_position_changed(self._initial_position)
        self._update_page_label()
        self._update_navigation()
        self.connect("map", self._on_map)
        self.connect("close-request", self._on_close_request)

    # -- UI construction -------------------------------------------------

    def _build_ui(self) -> None:
        header = Adw.HeaderBar()
        header.set_title_widget(
            Adw.WindowTitle(
                title=_("Choose Signature Position"),
                subtitle=_("Click or drag the stamp on the page"),
            )
        )

        self.cancel_button = Gtk.Button(label=_("Cancel"))
        self.cancel_button.connect("clicked", self._handle_cancel)
        set_accessible(self.cancel_button, _("Cancel"))
        header.pack_start(self.cancel_button)

        self.apply_button = Gtk.Button(label=_("Use This Position"))
        self.apply_button.add_css_class("suggested-action")
        self.apply_button.set_sensitive(False)
        self.apply_button.connect("clicked", self._handle_apply)
        set_accessible(self.apply_button, _("Use This Position"))
        header.pack_end(self.apply_button)

        toolbar = Adw.ToolbarView()
        toolbar.add_top_bar(header)

        content = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        content.set_margin_top(12)
        content.set_margin_bottom(12)
        content.set_margin_start(16)
        content.set_margin_end(16)

        self.file_label = Gtk.Label()
        self.file_label.set_label(format_scope_label(self._pdf_path.name, self._file_count))
        self.file_label.set_xalign(0)
        self.file_label.add_css_class("dim-label")
        set_accessible_description(
            self.file_label, _("File name and scope of the position selection")
        )
        content.append(self.file_label)

        nav_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self.prev_button = Gtk.Button(icon_name="go-previous-symbolic")
        self.prev_button.set_tooltip_text(_("Previous page"))
        set_accessible(self.prev_button, _("Previous page"))
        self.prev_button.connect("clicked", lambda *_: self._navigate(-1))
        nav_box.append(self.prev_button)

        self.page_label = Gtk.Label()
        self.page_label.set_hexpand(True)
        set_accessible_description(self.page_label, _("Current preview page"))
        nav_box.append(self.page_label)

        self.next_button = Gtk.Button(icon_name="go-next-symbolic")
        self.next_button.set_tooltip_text(_("Next page"))
        set_accessible(self.next_button, _("Next page"))
        self.next_button.connect("clicked", lambda *_: self._navigate(1))
        nav_box.append(self.next_button)
        content.append(nav_box)

        self.loading_label = Gtk.Label()
        self.loading_label.set_label(_("Loading preview..."))
        self.loading_label.set_xalign(0)
        self.loading_label.add_css_class("dim-label")
        self.loading_label.set_visible(False)
        set_accessible(self.loading_label, _("Loading preview"))
        content.append(self.loading_label)

        self.error_label = Gtk.Label()
        self.error_label.set_xalign(0)
        self.error_label.set_wrap(True)
        self.error_label.add_css_class("error")
        self.error_label.set_visible(False)
        set_accessible_description(self.error_label, _("Preview error details"))
        content.append(self.error_label)

        self.placement_view = PdfPlacementView(
            on_position_changed=self._on_position_changed,
            on_page_requested=self._handle_page_requested,
        )
        self._view = self.placement_view
        self._view.set_hexpand(True)
        self._view.set_vexpand(True)
        self._view.set_size_request(520, 380)

        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.AUTOMATIC, Gtk.PolicyType.AUTOMATIC)
        scroll.set_hexpand(True)
        scroll.set_vexpand(True)
        scroll.set_child(self._view)

        frame = Gtk.Frame()
        frame.set_child(scroll)
        content.append(frame)

        self.readout_label = Gtk.Label()
        self.readout_label.set_xalign(0)
        set_accessible_description(
            self.readout_label,
            _("Signature stamp center position on the current page"),
        )
        content.append(self.readout_label)

        self.hint_label = Gtk.Label(
            label=_(
                "Click or drag the stamp to reposition it. Arrow keys move 1 mm "
                "(Shift: 10 mm); Page Up and Page Down change page."
            )
        )
        self.hint_label.set_xalign(0)
        self.hint_label.set_wrap(True)
        self.hint_label.add_css_class("dim-label")
        content.append(self.hint_label)

        toolbar.set_content(content)
        self.set_content(toolbar)

    # -- Lazy loading ----------------------------------------------------

    def _on_map(self, *_args) -> None:
        self._start_initial_load()

    def _start_initial_load(self) -> None:
        if self._closed or self._state != "idle":
            return
        self._state = "loading"
        self._set_loading_ui()
        self._start_template_preview()
        self._generation += 1
        generation = self._generation
        thread = Thread(
            target=self._initial_worker,
            args=(generation,),
            daemon=True,
        )
        thread.start()

    def _initial_worker(self, generation: int) -> None:
        try:
            page_index, total_pages = determine_preview_page(self._pdf_path, self._page_spec)
        except PdfPreviewError as exc:
            GLib.idle_add(self._handle_error, generation, exc)
            return
        except Exception as exc:
            logger.debug(f"Could not determine preview page: {exc}")
            GLib.idle_add(
                self._handle_error,
                generation,
                PdfPreviewError("unreadable"),
            )
            return
        GLib.idle_add(self._begin_page, generation, page_index, total_pages)

    def _begin_page(self, generation: int, page_index: int, total_pages: int) -> bool:
        if self._closed or generation != self._generation:
            return False
        self._total_pages = max(0, int(total_pages))
        if self._total_pages > 0:
            clamped_index = max(0, min(int(page_index), self._total_pages - 1))
        else:
            clamped_index = 0
        self._page_index = clamped_index
        self._update_page_label()
        self._update_navigation()
        self._load_page(clamped_index)
        return False

    def _load_page(self, page_index: int) -> None:
        if self._closed:
            return
        if self._total_pages > 0 and (page_index < 0 or page_index >= self._total_pages):
            return
        self._page_index = int(page_index)
        self._state = "loading"
        self._error_message = None
        self._set_loading_ui()
        self._update_page_label()
        self._update_navigation()
        self._generation += 1
        generation = self._generation
        thread = Thread(
            target=self._render_worker,
            args=(generation, self._page_index),
            daemon=True,
        )
        thread.start()

    def _render_worker(self, generation: int, page_index: int) -> None:
        try:
            rendered = render_pdf_page(
                self._pdf_path,
                page_index,
                max_width_px=self.MAX_RENDER_WIDTH,
                max_height_px=self.MAX_RENDER_HEIGHT,
            )
        except PdfPreviewError as exc:
            GLib.idle_add(self._handle_error, generation, exc)
            return
        except Exception as exc:
            logger.debug(f"Could not render preview page {page_index}: {exc}")
            GLib.idle_add(
                self._handle_error,
                generation,
                PdfPreviewError("unreadable"),
            )
            return
        GLib.idle_add(self._apply_rendered_page, generation, rendered)

    def _apply_rendered_page(self, generation: int, rendered: RenderedPage) -> bool:
        if self._closed or generation != self._generation:
            return False
        try:
            pixbuf = create_page_pixbuf(rendered)
        except Exception as exc:
            logger.debug(f"Could not convert rendered page to pixbuf: {exc}")
            return self._handle_error(generation, PdfPreviewError("corrupt"))

        self._state = "ready"
        self._error_message = None
        self._page_index = int(rendered.page_index)
        self._view.set_page(
            pixbuf,
            rendered.display_width,
            rendered.display_height,
        )
        self._sync_readout_from_view()
        self.loading_label.set_visible(False)
        self.error_label.set_visible(False)
        self.apply_button.set_sensitive(True)
        self._update_page_label()
        self._update_navigation()
        return False

    def _handle_error(self, generation: int, error: PdfPreviewError) -> bool:
        if self._closed or generation != self._generation:
            return False
        message = format_preview_error(error)
        self._state = "error"
        self._error_message = message
        self.loading_label.set_visible(False)
        self.error_label.set_label(message)
        self.error_label.set_visible(True)
        self.apply_button.set_sensitive(False)
        clear_page = getattr(self._view, "clear_page", None)
        if callable(clear_page):
            clear_page()
        self._update_page_label()
        self._update_navigation()
        return False

    # -- Template preview ------------------------------------------------

    def _start_template_preview(self) -> None:
        if self._template_started:
            return
        self._template_started = True
        thread = Thread(target=self._template_worker, daemon=True)
        thread.start()

    def _template_worker(self) -> None:
        pixbuf = create_template_pixbuf(
            self._template_name,
            width_px=self.TEMPLATE_PREVIEW_WIDTH,
        )
        GLib.idle_add(self._apply_template_pixbuf, pixbuf)

    def _apply_template_pixbuf(self, pixbuf: GdkPixbuf.Pixbuf | None) -> bool:
        if self._closed:
            return False
        self._template_pixbuf = pixbuf
        self._view.set_template_image(pixbuf)
        return False

    def _load_template_preview(self) -> GdkPixbuf.Pixbuf | None:
        pixbuf = create_template_pixbuf(
            self._template_name,
            width_px=self.TEMPLATE_PREVIEW_WIDTH,
        )
        self._apply_template_pixbuf(pixbuf)
        return pixbuf

    # -- Navigation and readout -----------------------------------------

    def _handle_page_requested(self, delta: int) -> None:
        self._navigate(delta)

    def _navigate(self, delta: int) -> None:
        if self._closed or self._page_index is None or self._total_pages <= 0:
            return
        target = self._page_index + int(delta)
        if target < 0 or target >= self._total_pages:
            return
        self._load_page(target)

    def _on_position_changed(self, position: CustomPosition) -> None:
        if not isinstance(position, CustomPosition):
            return
        self._position = position
        self._update_readout(position)

    def _update_readout(self, position: CustomPosition) -> None:
        self.readout_label.set_label(format_position_readout(position))

    def _sync_readout_from_view(self) -> None:
        position = self._view.get_position()
        if isinstance(position, CustomPosition):
            self._on_position_changed(position)

    def _update_page_label(self) -> None:
        if self._page_index is None and self._state == "error":
            self.page_label.set_label(_("Page unavailable"))
        elif self._page_index is None:
            self.page_label.set_label(_("Loading page..."))
        elif self._total_pages > 0:
            self.page_label.set_label(
                _("Page {} of {}").format(self._page_index + 1, self._total_pages)
            )
        else:
            self.page_label.set_label(_("Page {}").format(self._page_index + 1))

    def _update_navigation(self) -> None:
        if self._page_index is None or self._total_pages <= 1:
            can_previous = False
            can_next = False
        else:
            can_previous = self._page_index > 0
            can_next = self._page_index < self._total_pages - 1
        self.prev_button.set_sensitive(can_previous)
        self.next_button.set_sensitive(can_next)

    def _set_loading_ui(self) -> None:
        self.error_label.set_visible(False)
        self.loading_label.set_visible(True)
        self.apply_button.set_sensitive(False)

    # -- Actions ---------------------------------------------------------

    def _notify_cancel(self) -> None:
        if self._apply_notified or self._cancel_notified:
            return
        self._cancel_notified = True
        if self._on_cancel is not None:
            self._on_cancel()

    def _handle_cancel(self, *_args) -> None:
        if self._closed or self._apply_notified:
            return
        self._closed = True
        try:
            self._notify_cancel()
        finally:
            self.close()

    def _on_close_request(self, *_args) -> bool:
        self._closed = True
        self._notify_cancel()
        return False

    def _handle_apply(self, *_args) -> None:
        if self._apply_notified or self._closed:
            return
        if self._state != "ready" or self._error_message is not None:
            return
        position = self._view.get_position()
        if not isinstance(position, CustomPosition):
            position = self._position
        self._apply_notified = True
        try:
            if self._on_apply is not None:
                self._on_apply(position)
        finally:
            self._closed = True
            self.close()
