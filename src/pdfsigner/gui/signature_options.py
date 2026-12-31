"""Pure signature options helpers shared by the Qt dialogs.

This module contains no Qt imports so the selection semantics can be tested
and reused independently from the presentation layer.
"""

from __future__ import annotations

from dataclasses import dataclass, field, replace

from loguru import logger

from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signature import load_template
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.i18n import _

CUSTOM_POSITION_ID = PositionPreference.CUSTOM.value
PAGE_IDS: tuple[str, ...] = ("last", "first", "all", "custom")
POSITION_IDS: tuple[str, ...] = (
    "auto",
    "bottom_right",
    "bottom_left",
    "bottom_center",
    "top_right",
    "top_left",
    "custom",
)


@dataclass
class SignatureOptionsResult:
    """Result collected from the signature options dialog."""

    appearance: SignatureAppearance
    template: str
    metadata: dict[str, str] = field(default_factory=dict)

    @property
    def reason(self) -> str:
        """Signature reason metadata."""
        return self.metadata.get("reason", "")

    @property
    def location(self) -> str:
        """Signature location metadata."""
        return self.metadata.get("location", "")

    @property
    def contact_info(self) -> str:
        """Signature contact metadata."""
        return self.metadata.get("contact_info", "")


def coerce_named_preference(position_id: str | None) -> PositionPreference:
    """Return a named (non-custom) preference, resetting invalid values to auto."""
    if not position_id or position_id == CUSTOM_POSITION_ID:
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
            position_preference=coerce_named_preference(position_id),
            custom_position=None,
        )

    if position_id == CUSTOM_POSITION_ID:
        if custom_position is None:
            raise ValueError("CUSTOM position preference requires custom_position")
        preference = PositionPreference.CUSTOM
        resolved_custom = custom_position
    else:
        preference = coerce_named_preference(position_id)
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


def get_template_choices() -> list[tuple[str, str]]:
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


def get_page_choices() -> list[tuple[str, str]]:
    """Return (value, label) pairs for page selection."""
    return [
        ("last", _("Last page")),
        ("first", _("First page")),
        ("all", _("All pages")),
        ("custom", _("Custom...")),
    ]


def get_position_choices() -> list[tuple[str, str]]:
    """Return (value, label) pairs for position selection."""
    return [
        ("auto", _("Automatic (find free space)")),
        ("bottom_right", _("Bottom right")),
        ("bottom_left", _("Bottom left")),
        ("bottom_center", _("Bottom center")),
        ("top_right", _("Top right")),
        ("top_left", _("Top left")),
        ("custom", _("Custom (select in preview)...")),
    ]
