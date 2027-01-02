"""Pure signature options helpers shared by the Qt dialogs.

This module contains no Qt imports so the selection semantics can be tested
and reused independently from the presentation layer.
"""

from __future__ import annotations

import math
from collections.abc import Sequence
from dataclasses import dataclass, field, replace

from loguru import logger

from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signature import load_template
from pdfsigner.core.signer.appearance_defaults import (
    TEXT_STAMP_VALUE,
    get_template_properties,
)
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.signer.signature_fields import SignatureFieldInfo
from pdfsigner.core.validator.pades_expectation import PAdESExpectation, predict_pades_level
from pdfsigner.i18n import _

# Combo-box value for creating a new signature field automatically.
NEW_FIELD_VALUE = ""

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
    field_name: str | None = None
    visible: bool | None = None
    page: int | str | None = None
    pades_expectation: PAdESExpectation | None = None

    def __post_init__(self) -> None:
        if self.visible is None:
            self.visible = bool(self.appearance.visible)
        if self.page is None:
            self.page = self.appearance.page

    @property
    def expected_pades_level(self) -> str | None:
        """Expected pre-signing PAdES level label, or None when unavailable."""
        if self.pades_expectation is None:
            return None
        return self.pades_expectation.level.value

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


def pades_expectation_headline(expectation: PAdESExpectation) -> str:
    """Short pre-signing expectation label; never presented as achieved."""
    return _(
        "Expected PAdES level: {level} (pre-signing expectation; verify after signing)"
    ).format(level=expectation.level.value)


def format_pades_expectation(
    expectation: PAdESExpectation,
    *,
    include_reasons: bool = True,
    max_caveats: int | None = None,
) -> str:
    """Format an expectation with reasons and caveats for display."""
    lines = [pades_expectation_headline(expectation)]
    if include_reasons and expectation.reasons:
        lines.append(_("Reasons: {reasons}").format(reasons="; ".join(expectation.reasons)))
    caveats = list(expectation.caveats)
    if caveats:
        if max_caveats is not None and len(caveats) > max_caveats:
            shown = caveats[:max_caveats]
            extra = len(caveats) - max_caveats
            lines.append(
                _("Caveats: {caveats} (+{count} more)").format(
                    caveats="; ".join(shown),
                    count=extra,
                )
            )
        else:
            lines.append(_("Caveats: {caveats}").format(caveats="; ".join(caveats)))
    return "\n".join(lines)


def predict_and_format_pades_expectation(
    settings: object,
    *,
    cert_chain_complete: bool | None = None,
    include_reasons: bool = True,
    max_caveats: int | None = None,
) -> tuple[PAdESExpectation, str]:
    """Predict the expected PAdES level and format it for the UI."""
    expectation = predict_pades_level(settings, cert_chain_complete=cert_chain_complete)
    return expectation, format_pades_expectation(
        expectation,
        include_reasons=include_reasons,
        max_caveats=max_caveats,
    )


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


def _positive_dimension_or(value: object, fallback: float) -> float:
    try:
        numeric = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError):
        return float(fallback)
    if not math.isfinite(numeric) or numeric <= 0:
        return float(fallback)
    return numeric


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
    visible: bool | None = None,
) -> SignatureAppearance:
    """Build an appearance from dialog selections, preserving default fields.

    ``TEXT_STAMP_VALUE`` (or an empty template with ``visible=True``) builds a
    visible text stamp without a template. An empty template with visibility
    omitted keeps the legacy invisible behavior.
    """
    normalized_template = "" if template_id in ("", TEXT_STAMP_VALUE) else str(template_id)
    if visible is None:
        visible = bool(template_id)

    if not visible:
        return replace(
            default_appearance,
            visible=False,
            template="",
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

    if normalized_template:
        properties = get_template_properties(
            normalized_template,
            loader=load_template,
        )
        if properties is not None:
            template_width, template_height, template_has_qr = properties
            resolved_width = _positive_dimension_or(width_mm, template_width)
            resolved_height = _positive_dimension_or(height_mm, template_height)
            resolved_qr = True if template_has_qr else bool(default_appearance.qr_enabled)
            resolved_image = None
        else:
            resolved_width = float(width_mm)
            resolved_height = float(height_mm)
            resolved_qr = bool(default_appearance.qr_enabled)
            resolved_image = default_appearance.image_path
        return replace(
            default_appearance,
            visible=True,
            template=normalized_template,
            page=page or "last",
            width_mm=resolved_width,
            height_mm=resolved_height,
            image_path=resolved_image,
            qr_enabled=resolved_qr,
            position_preference=preference,
            custom_position=resolved_custom,
        )

    return replace(
        default_appearance,
        visible=True,
        template="",
        page=page or "last",
        width_mm=float(width_mm),
        height_mm=float(height_mm),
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

    # Invisible metadata-only, then visible text stamp without a template.
    choices = [
        ("", _("Invisible (metadata only)")),
        (TEXT_STAMP_VALUE, _("Text stamp (no template)")),
    ]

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


def get_field_choices(fields: Sequence[SignatureFieldInfo]) -> list[tuple[str, str]]:
    """Return ``(value, label)`` pairs for the signature field selector."""
    choices: list[tuple[str, str]] = [(NEW_FIELD_VALUE, _("New signature field (automatic)"))]
    for field_info in fields:
        if field_info.rejection_reason:
            label = _("{} — unavailable: {}").format(field_info.name, field_info.rejection_reason)
        else:
            label = field_info.name
        choices.append((field_info.name, label))
    return choices


def format_signature_field_info(field_info: SignatureFieldInfo) -> str:
    """Format the field name, page number and widget rectangle for display."""
    page = (
        str(field_info.page_index + 1)
        if isinstance(field_info.page_index, int) and field_info.page_index >= 0
        else "?"
    )
    rect = field_info.rect
    if isinstance(rect, tuple) and len(rect) == 4:
        rect_text = ", ".join(f"{float(value):g}" for value in rect)
    else:
        rect_text = "—"
    return _("Field '{name}' · page {page} · rect ({rect})").format(
        name=field_info.name,
        page=page,
        rect=rect_text,
    )


def intersect_signature_fields(
    field_lists: Sequence[Sequence[SignatureFieldInfo]],
    file_names: Sequence[str] | None = None,
) -> list[SignatureFieldInfo]:
    """Return fields available in every file of a batch, in first-file order.

    Rejection reasons from any file are merged onto the common field entry so
    the selector can disable it with an actionable explanation.
    """
    if not field_lists:
        return []
    first = list(field_lists[0])
    if len(field_lists) == 1:
        return first
    common_names = {field_info.name for field_info in first}
    for fields in field_lists[1:]:
        common_names &= {field_info.name for field_info in fields}
    merged: list[SignatureFieldInfo] = []
    for field_info in first:
        if field_info.name not in common_names:
            continue
        reasons: list[str] = []
        if field_info.rejection_reason:
            reasons.append(field_info.rejection_reason)
        for index, fields in enumerate(field_lists[1:], start=1):
            other = next((item for item in fields if item.name == field_info.name), None)
            if other is None or not other.rejection_reason:
                continue
            reason = other.rejection_reason
            if file_names is not None and index < len(file_names):
                reason = f"{reason} ({file_names[index]})"
            if reason not in reasons:
                reasons.append(reason)
        if reasons:
            merged.append(replace(field_info, rejection_reason="; ".join(reasons)))
        else:
            merged.append(field_info)
    return merged
