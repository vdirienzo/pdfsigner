"""Signature options dialog for configuring stamp, position and metadata."""

from dataclasses import replace
from pathlib import Path

import gi

gi.require_version("Gtk", "4.0")
from gi.repository import Gtk
from loguru import logger

from pdfsigner.config.settings import get_settings
from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signature import load_template
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.gui.a11y import set_accessible
from pdfsigner.i18n import _
from pdfsigner.ui.dialogs.position_preview_dialog import PositionPreviewDialog

_CUSTOM_POSITION_ID = PositionPreference.CUSTOM.value


def _coerce_named_preference(position_id: str | None) -> PositionPreference:
    """Return a named (non-custom) preference, resetting invalid values to auto."""
    if not position_id or position_id == _CUSTOM_POSITION_ID:
        return PositionPreference.AUTO
    try:
        preference = PositionPreference(position_id)
    except ValueError:
        return PositionPreference.AUTO
    if preference is PositionPreference.CUSTOM:
        return PositionPreference.AUTO
    return preference


def resolve_template_dimensions(
    template_id: str,
    fallback_width: float,
    fallback_height: float,
) -> tuple[float, float]:
    """Return effective stamp dimensions for a template or fallback defaults."""
    fallback = (float(fallback_width), float(fallback_height))
    if not template_id:
        return fallback
    try:
        template = load_template(template_id)
    except Exception as exc:
        logger.debug(f"Could not load template '{template_id}' for dimensions: {exc}")
        return fallback
    if template is None:
        return fallback
    try:
        return (float(template.width_mm), float(template.height_mm))
    except (TypeError, ValueError):
        return fallback


def build_signature_appearance(
    default_appearance: SignatureAppearance,
    template_id: str,
    page: str,
    position_id: str,
    custom_position: CustomPosition | None,
    width_mm: float,
    height_mm: float,
) -> SignatureAppearance:
    """Build an appearance from dialog selections, preserving default fields."""
    if not template_id:
        return replace(
            default_appearance,
            visible=False,
            page="last",
            width_mm=default_appearance.width_mm,
            height_mm=default_appearance.height_mm,
            position_preference=_coerce_named_preference(position_id),
            custom_position=None,
        )

    if position_id == _CUSTOM_POSITION_ID:
        if custom_position is None:
            raise ValueError("CUSTOM position preference requires custom_position")
        preference = PositionPreference.CUSTOM
        resolved_custom = custom_position
    else:
        preference = _coerce_named_preference(position_id)
        resolved_custom = None

    return replace(
        default_appearance,
        visible=True,
        page=page or "last",
        width_mm=width_mm,
        height_mm=height_mm,
        position_preference=preference,
        custom_position=resolved_custom,
    )


def _get_template_choices() -> list[tuple[str, str]]:
    """Get available template choices as (value, display_name) tuples."""
    try:
        from pdfsigner.core.signature import list_all_templates

        templates = list_all_templates()
    except ImportError:
        templates = []

    # Start with "invisible" option (no stamp)
    choices = [("", _("Invisible (metadata only)"))]

    template_labels = {
        "default": _("Default (simple text)"),
        "corporate": _("Corporate"),
        "minimal": _("Minimal"),
        "with_qr": _("With QR Code"),
    }

    for name, source in templates:
        label = template_labels.get(name, name.replace("_", " ").title())
        if source == "user":
            label = f"{label} ({_('custom')})"
        choices.append((name, label))

    return choices


class SignatureOptionsDialog(Gtk.Dialog):
    """Dialog to configure signature template, position and metadata before signing."""

    def __init__(
        self,
        parent: Gtk.Window | None = None,
        total_pages: int = 1,
        default_appearance: SignatureAppearance | None = None,
        preview_files: list[Path] | None = None,
    ):
        """Initialize the options dialog."""
        super().__init__(
            title=_("Signature Options"),
            transient_for=parent,
            modal=True,
        )

        self.total_pages = total_pages
        self.default_appearance = default_appearance or SignatureAppearance()
        self.preview_files: list[Path] = list(preview_files) if preview_files else []

        self._updating_position = False
        self._preview_dialog: PositionPreviewDialog | None = None
        self._preview_restore_position_id: str | None = None
        self._custom_position: CustomPosition | None = None

        default_preference = self.default_appearance.position_preference
        if (
            isinstance(default_preference, PositionPreference)
            and default_preference is PositionPreference.CUSTOM
        ):
            default_custom = getattr(self.default_appearance, "custom_position", None)
            if isinstance(default_custom, CustomPosition):
                self._custom_position = default_custom
            self._previous_position_id = PositionPreference.AUTO.value
        else:
            self._previous_position_id = (
                default_preference.value
                if isinstance(default_preference, PositionPreference)
                else PositionPreference.AUTO.value
            )

        settings = get_settings()
        self.default_template = settings.signature_template or ""
        self._template_choices = _get_template_choices()

        self.set_default_size(420, -1)

        cancel_button = self.add_button(_("Cancel"), Gtk.ResponseType.CANCEL)
        set_accessible(cancel_button, _("Cancel"))
        ok_button = self.add_button(_("Sign"), Gtk.ResponseType.OK)
        ok_button.add_css_class("suggested-action")
        set_accessible(ok_button, _("Sign files"))

        content = self.get_content_area()
        content.set_spacing(12)
        content.set_margin_top(16)
        content.set_margin_bottom(8)
        content.set_margin_start(16)
        content.set_margin_end(16)

        self.options_grid = Gtk.Grid()
        self.options_grid.set_row_spacing(12)
        self.options_grid.set_column_spacing(16)

        self._build_template_section()
        self._build_position_section()
        content.append(self.options_grid)
        self._build_metadata_section(content, settings)

        # Connect template change signal AFTER all widgets exist
        self.template_combo.connect("changed", self._on_template_changed)
        self._update_position_options_visibility()

    def _build_template_section(self) -> None:
        """Build the stamp template selector (grid row 0)."""
        template_label = Gtk.Label(label=_("Stamp"))
        template_label.set_xalign(0)
        template_label.add_css_class("dim-label")
        self.options_grid.attach(template_label, 0, 0, 1, 1)

        self.template_combo = Gtk.ComboBoxText()
        for value, label in self._template_choices:
            self.template_combo.append(value, label)
        self.template_combo.set_hexpand(True)
        set_accessible(
            self.template_combo,
            _("Stamp template"),
            _("Select the visual stamp template"),
        )

        self.template_combo.set_active_id(self.default_template)
        if self.template_combo.get_active_id() is None:
            self.template_combo.set_active(0)

        self.options_grid.attach(self.template_combo, 1, 0, 1, 1)

    def _build_position_section(self) -> None:
        """Build the page and position selectors (grid rows 1-4)."""
        self._build_page_selector()
        self._build_position_selector()

    def _build_page_selector(self) -> None:
        """Build page selection combo and custom entry (grid rows 1-2)."""
        self.page_label = Gtk.Label(label=_("Page"))
        self.page_label.set_xalign(0)
        self.page_label.add_css_class("dim-label")
        self.options_grid.attach(self.page_label, 0, 1, 1, 1)

        self.page_combo = Gtk.ComboBoxText()
        self.page_combo.append("last", _("Last page"))
        self.page_combo.append("first", _("First page"))
        self.page_combo.append("all", _("All pages"))
        self.page_combo.append("custom", _("Custom..."))
        self.page_combo.set_hexpand(True)
        set_accessible(self.page_combo, _("Page selection"), _("Select which pages to sign"))
        self.page_combo.connect("changed", self._on_page_combo_changed)
        self.options_grid.attach(self.page_combo, 1, 1, 1, 1)

        # Custom page entry (initially hidden)
        self.custom_label = Gtk.Label(label=_("Pages"))
        self.custom_label.set_xalign(0)
        self.custom_label.add_css_class("dim-label")
        self.custom_label.set_visible(False)
        self.options_grid.attach(self.custom_label, 0, 2, 1, 1)

        self.custom_page_entry = Gtk.Entry()
        self.custom_page_entry.set_placeholder_text(_("e.g., 1,3,5 or 1-3"))
        self.custom_page_entry.set_hexpand(True)
        set_accessible(self.custom_page_entry, _("Custom pages"), _("Enter page numbers or ranges"))
        self.custom_page_entry.set_visible(False)
        self.options_grid.attach(self.custom_page_entry, 1, 2, 1, 1)

        # Set default page selection
        default_page = self.default_appearance.page
        if default_page in ("last", "first", "all"):
            self.page_combo.set_active_id(default_page)
        elif isinstance(default_page, str) and any(c in default_page for c in ",-"):
            self.page_combo.set_active_id("custom")
            self.custom_page_entry.set_text(default_page)
            self.custom_label.set_visible(True)
            self.custom_page_entry.set_visible(True)
        else:
            self.page_combo.set_active_id("last")

    def _build_position_selector(self) -> None:
        """Build position preference combo and preview button (grid rows 3-4)."""
        self.pos_label = Gtk.Label(label=_("Position"))
        self.pos_label.set_xalign(0)
        self.pos_label.add_css_class("dim-label")
        self.options_grid.attach(self.pos_label, 0, 3, 1, 1)

        self.position_combo = Gtk.ComboBoxText()
        self.position_combo.append("auto", _("Automatic (find free space)"))
        self.position_combo.append("bottom_right", _("Bottom right"))
        self.position_combo.append("bottom_left", _("Bottom left"))
        self.position_combo.append("bottom_center", _("Bottom center"))
        self.position_combo.append("top_right", _("Top right"))
        self.position_combo.append("top_left", _("Top left"))
        self.position_combo.append("custom", _("Custom (select in preview)..."))
        self.position_combo.set_hexpand(True)
        set_accessible(
            self.position_combo,
            _("Signature position"),
            _("Select where to place the signature on the page"),
        )
        self.position_combo.set_active_id(self.default_appearance.position_preference.value)
        self.options_grid.attach(self.position_combo, 1, 3, 1, 1)

        self.preview_button = Gtk.Button(label=_("Preview..."))
        self.preview_button.set_tooltip_text(
            _("Open the PDF preview to choose the signature position")
        )
        set_accessible(
            self.preview_button,
            _("Preview position"),
            _("Open the PDF preview to choose the signature position"),
        )
        self.preview_button.connect("clicked", self._on_preview_clicked)
        self.options_grid.attach(self.preview_button, 2, 3, 1, 1)

        self.position_summary_label = Gtk.Label()
        self.position_summary_label.set_xalign(0)
        self.position_summary_label.add_css_class("dim-label")
        self.position_summary_label.set_visible(False)
        self.options_grid.attach(self.position_summary_label, 1, 4, 2, 1)

        self.position_combo.connect("changed", self._on_position_changed)

    def _build_metadata_section(self, content: Gtk.Box, settings: object) -> None:
        """Build the collapsible signature metadata section."""
        info_grid = Gtk.Grid()
        info_grid.set_row_spacing(8)
        info_grid.set_column_spacing(12)
        info_grid.set_margin_top(8)
        info_grid.set_margin_start(8)

        self.reason_entry = self._add_info_field(
            info_grid,
            0,
            _("Reason"),
            _("e.g., I approve this document"),
            _("Signature reason"),
            _("Enter the reason for signing"),
            settings.default_signature_reason,
        )
        self.location_entry = self._add_info_field(
            info_grid,
            1,
            _("Location"),
            _("e.g., New York, NY"),
            _("Signature location"),
            _("Enter the location where you are signing"),
            settings.default_signature_location,
        )
        self.contact_entry = self._add_info_field(
            info_grid,
            2,
            _("Contact Info"),
            _("e.g., email@company.com"),
            _("Contact information"),
            _("Enter your contact information"),
            settings.default_signature_contact,
        )

        self.info_expander = Gtk.Expander(label=_("Additional Information"))
        self.info_expander.set_expanded(False)
        self.info_expander.set_child(info_grid)
        self.info_expander.set_margin_top(8)
        self.info_expander.connect("notify::expanded", self._on_expander_toggled)
        content.append(self.info_expander)

    def _add_info_field(
        self,
        grid: Gtk.Grid,
        row: int,
        label_text: str,
        placeholder: str,
        a11y_label: str,
        a11y_desc: str,
        default_value: str = "",
    ) -> Gtk.Entry:
        """Add a labeled entry field to the info grid and return the entry widget."""
        label = Gtk.Label(label=label_text)
        label.set_xalign(0)
        label.add_css_class("dim-label")
        grid.attach(label, 0, row, 1, 1)

        entry = Gtk.Entry()
        entry.set_placeholder_text(placeholder)
        entry.set_hexpand(True)
        set_accessible(entry, a11y_label, a11y_desc)
        if default_value:
            entry.set_text(default_value)
        grid.attach(entry, 1, row, 1, 1)
        return entry

    def _on_expander_toggled(self, expander: Gtk.Expander, _pspec: object) -> None:
        """Handle expander toggle to resize dialog appropriately."""
        if not expander.get_expanded():
            self.set_default_size(420, -1)
            self.queue_resize()

    def _on_template_changed(self, combo: Gtk.ComboBoxText | None = None) -> None:
        """Handle template selection change."""
        self._update_position_options_visibility()

    def _update_position_options_visibility(self) -> None:
        """Show/hide position options based on template selection."""
        template_id = self.template_combo.get_active_id()
        is_visible = bool(template_id)

        self.page_label.set_visible(is_visible)
        self.page_combo.set_visible(is_visible)
        self.pos_label.set_visible(is_visible)
        self.position_combo.set_visible(is_visible)
        self.preview_button.set_visible(is_visible)

        if not is_visible:
            self.custom_label.set_visible(False)
            self.custom_page_entry.set_visible(False)
            self.position_summary_label.set_visible(False)
            self._custom_position = None
            if self._get_position_id() == _CUSTOM_POSITION_ID:
                self._set_position_id(self._previous_position_id)
        else:
            self._update_position_summary()

    def _on_page_combo_changed(self, combo: Gtk.ComboBoxText | None = None) -> None:
        """Show/hide custom page entry based on selection."""
        source = combo if combo is not None else self.page_combo
        is_custom = source.get_active_id() == "custom"
        self.custom_label.set_visible(is_custom)
        self.custom_page_entry.set_visible(is_custom)
        if is_custom:
            self.custom_page_entry.grab_focus()

    def _get_position_id(self) -> str:
        """Return the active position id, defaulting safely when unavailable."""
        position_id = self.position_combo.get_active_id()
        if isinstance(position_id, str) and position_id:
            return position_id
        return PositionPreference.AUTO.value

    def _position_id_from_combo(self, combo: Gtk.ComboBoxText | None = None) -> str:
        source = combo if combo is not None else self.position_combo
        if source is None:
            return PositionPreference.AUTO.value
        position_id = source.get_active_id()
        if isinstance(position_id, str) and position_id:
            return position_id
        return PositionPreference.AUTO.value

    def _set_position_id(self, position_id: str) -> None:
        """Programmatically select a position without re-triggering preview."""
        previous = self._updating_position
        self._updating_position = True
        try:
            self.position_combo.set_active_id(position_id)
        finally:
            self._updating_position = previous

    def _resolve_page_spec(self) -> str:
        """Resolve the current page selection, including custom page text."""
        page_id = self.page_combo.get_active_id()
        if not isinstance(page_id, str) or not page_id:
            page_id = "last"
        if page_id == "custom":
            text = self.custom_page_entry.get_text()
            text = text.strip() if isinstance(text, str) else ""
            return text or "last"
        return page_id

    def _effective_dimensions(self, template_id: str) -> tuple[float, float]:
        return resolve_template_dimensions(
            template_id,
            float(self.default_appearance.width_mm),
            float(self.default_appearance.height_mm),
        )

    def _first_preview_path(self) -> Path | None:
        """Return the first preview file without opening or reading it."""
        if not self.preview_files:
            return None
        candidate = self.preview_files[0]
        if candidate is None:
            return None
        if isinstance(candidate, str) and not candidate.strip():
            return None
        try:
            path = candidate if isinstance(candidate, Path) else Path(candidate)
        except (TypeError, ValueError, OSError):
            return None
        if not str(path).strip() or str(path).strip() == ".":
            return None
        return path

    def _update_position_summary(self) -> None:
        """Show a short custom position readout when a custom position is applied."""
        if not hasattr(self, "position_summary_label"):
            return
        if self._get_position_id() == _CUSTOM_POSITION_ID and isinstance(
            self._custom_position, CustomPosition
        ):
            self.position_summary_label.set_label(
                _("Custom position: {}% from left, {}% from top").format(
                    round(self._custom_position.x * 100),
                    round(self._custom_position.y * 100),
                )
            )
            self.position_summary_label.set_visible(True)
        else:
            self.position_summary_label.set_visible(False)

    def _restore_previous_position(self, position_id: str | None = None) -> None:
        """Restore the position that was selected before opening the preview."""
        if position_id is not None:
            target = position_id
        elif self._preview_restore_position_id is not None:
            target = self._preview_restore_position_id
        else:
            target = self._previous_position_id or PositionPreference.AUTO.value
        if not isinstance(target, str) or not target:
            target = PositionPreference.AUTO.value
        self._set_position_id(target)
        if target != _CUSTOM_POSITION_ID:
            self._previous_position_id = target
        self._preview_restore_position_id = None
        self._update_position_summary()

    def _on_position_changed(self, combo: Gtk.ComboBoxText | None = None) -> None:
        """Open the preview when custom is selected; track named positions."""
        if self._updating_position:
            return
        position_id = self._position_id_from_combo(combo)
        if position_id == _CUSTOM_POSITION_ID:
            self._open_position_preview(self._previous_position_id)
            return
        self._previous_position_id = position_id
        self._preview_restore_position_id = None
        self._update_position_summary()

    def _on_preview_clicked(self, _button: object = None) -> None:
        """Open the position preview directly from the Preview button."""
        template_id = self.get_selected_template()
        if not template_id:
            return
        current_position = self._get_position_id()
        restore_id = (
            _CUSTOM_POSITION_ID if current_position == _CUSTOM_POSITION_ID else current_position
        )
        self._open_position_preview(restore_id)

    def _open_position_preview(self, restore_position_id: str | None = None) -> bool:
        """Open the placement preview dialog for the current options."""
        template_id = self.get_selected_template()
        if not template_id:
            self._restore_previous_position(restore_position_id)
            return False

        pdf_path = self._first_preview_path()
        if pdf_path is None:
            self._restore_previous_position(restore_position_id)
            return False

        page_spec = self._resolve_page_spec()
        width_mm, height_mm = self._effective_dimensions(template_id)
        self._preview_restore_position_id = restore_position_id
        try:
            dialog = PositionPreviewDialog(
                parent=self,
                pdf_path=pdf_path,
                page_spec=page_spec,
                template_name=template_id,
                width_mm=width_mm,
                height_mm=height_mm,
                initial_position=self._custom_position,
                on_apply=self._on_preview_applied,
                on_cancel=self._on_preview_cancelled,
                file_count=len(self.preview_files),
            )
        except Exception as exc:
            logger.debug(f"Could not create position preview dialog: {exc}")
            self._restore_previous_position(restore_position_id)
            return False

        self._preview_dialog = dialog
        try:
            present = getattr(dialog, "present", None)
            if callable(present):
                present()
        except Exception as exc:
            logger.debug(f"Could not present position preview dialog: {exc}")
            self._preview_dialog = None
            self._restore_previous_position(restore_position_id)
            return False
        return True

    def _on_preview_applied(self, position: CustomPosition) -> None:
        """Store the chosen custom position and keep custom selected."""
        self._preview_dialog = None
        self._preview_restore_position_id = None
        if not isinstance(position, CustomPosition):
            return
        self._custom_position = position
        self._set_position_id(_CUSTOM_POSITION_ID)
        self._update_position_summary()

    def _on_preview_cancelled(self) -> None:
        """Restore the previous position when the preview is cancelled."""
        self._preview_dialog = None
        self._restore_previous_position()

    def get_selected_template(self) -> str:
        """Get the selected template name."""
        return self.template_combo.get_active_id() or ""

    def get_signature_metadata(self) -> dict[str, str]:
        """Get signature metadata (reason, location, contact_info)."""
        return {
            "reason": self.reason_entry.get_text().strip(),
            "location": self.location_entry.get_text().strip(),
            "contact_info": self.contact_entry.get_text().strip(),
        }

    def get_appearance(self) -> SignatureAppearance:
        """Get the selected configuration."""
        template_id = self.get_selected_template()
        page = self._resolve_page_spec()
        position_id = self._get_position_id()
        width_mm, height_mm = self._effective_dimensions(template_id)
        return build_signature_appearance(
            self.default_appearance,
            template_id,
            page,
            position_id,
            self._custom_position,
            width_mm,
            height_mm,
        )


def ask_signature_options(
    parent: Gtk.Window | None = None,
    total_pages: int = 1,
    default_appearance: SignatureAppearance | None = None,
    preview_files: list[Path] | None = None,
) -> tuple[SignatureAppearance, str, dict[str, str]] | None:
    """Show options dialog. Returns (appearance, template, metadata) or None if cancelled."""
    dialog = SignatureOptionsDialog(
        parent=parent,
        total_pages=total_pages,
        default_appearance=default_appearance,
        preview_files=preview_files,
    )

    response = dialog.run()
    if response == Gtk.ResponseType.OK:
        result = (
            dialog.get_appearance(),
            dialog.get_selected_template(),
            dialog.get_signature_metadata(),
        )
    else:
        result = None

    dialog.destroy()
    return result
