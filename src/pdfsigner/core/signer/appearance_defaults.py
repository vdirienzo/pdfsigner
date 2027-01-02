"""Single resolution of signature appearance preferences and explicit overrides.

This module centralizes how persisted settings, selected templates and explicit
caller overrides combine into a :class:`SignatureAppearance`. Core callers
(CLI, API, GUI) must resolve appearance here instead of reading individual
settings in stamp/render helpers.
"""

from __future__ import annotations

import math
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from loguru import logger

from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference

if TYPE_CHECKING:
    from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
    from pdfsigner.core.signer.pdf_signer import SignatureAppearance

# Combo-box pseudo value representing a visible text stamp without a template.
TEXT_STAMP_VALUE = "__text__"

# Named positions accepted by CLI/API (custom positions are GUI-only).
SUPPORTED_POSITIONS: tuple[str, ...] = (
    PositionPreference.AUTO.value,
    PositionPreference.BOTTOM_RIGHT.value,
    PositionPreference.BOTTOM_LEFT.value,
    PositionPreference.BOTTOM_CENTER.value,
    PositionPreference.TOP_RIGHT.value,
    PositionPreference.TOP_LEFT.value,
)

_DEFAULT_WIDTH_MM = 50.0
_DEFAULT_HEIGHT_MM = 20.0


def _optional_positive_float(value: Any) -> float | None:
    """Return a finite positive float, or None for missing/invalid values."""
    if value is None or isinstance(value, bool):
        return None
    try:
        numeric = float(value)
    except (TypeError, ValueError):
        return None
    if not math.isfinite(numeric) or numeric <= 0:
        return None
    return numeric


def _positive_float_or(value: Any, fallback: float) -> float:
    parsed = _optional_positive_float(value)
    return parsed if parsed is not None else fallback


def _coerce_path(value: Any) -> Path | None:
    if value is None:
        return None
    if isinstance(value, Path):
        return value
    if isinstance(value, str):
        if not value.strip():
            return None
        return Path(value)
    return None


def _coerce_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    if isinstance(value, str):
        return value.strip().lower() in ("1", "true", "yes", "on")
    return False


def _normalize_template_name(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    stripped = value.strip()
    if not stripped or stripped == TEXT_STAMP_VALUE:
        return ""
    return stripped


def _coerce_position(value: Any) -> PositionPreference:
    if isinstance(value, PositionPreference):
        if value is PositionPreference.CUSTOM:
            return PositionPreference.AUTO
        return value
    if isinstance(value, str) and value:
        try:
            preference = PositionPreference(value)
        except ValueError:
            return PositionPreference.AUTO
        if preference is PositionPreference.CUSTOM:
            return PositionPreference.AUTO
        return preference
    return PositionPreference.AUTO


def _coerce_page(value: Any) -> int | str:
    if isinstance(value, bool) or value is None:
        return "last"
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        stripped = value.strip()
        return stripped or "last"
    return "last"


def coerce_named_preference(position: Any) -> PositionPreference:
    """Return a named (non-custom) preference, resetting invalid values to auto."""
    return _coerce_position(position)


def validate_template_name(template_name: str | None) -> str:
    """Return a normalized template name or raise when it does not exist.

    Empty values and the GUI text-stamp pseudo value are valid and resolve to
    an empty template name. Missing, unreadable or invalid templates raise
    ``ValueError`` so callers can reject explicit invalid selections before
    starting a signing job.
    """
    normalized = _normalize_template_name(template_name)
    if not normalized:
        return ""
    try:
        from pdfsigner.core.signature import load_template

        template = load_template(normalized)
    except Exception as exc:
        raise ValueError(f"Invalid signature template: {normalized}") from exc
    if template is None:
        raise ValueError(f"Signature template not found: {normalized}")
    return normalized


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
    """Build an appearance from template/page/position selections.

    Shared by the GUI options dialog and available to CLI/API callers. It
    preserves unrelated fields from ``default_appearance`` (show date/name,
    metadata flags, etc.). ``TEXT_STAMP_VALUE`` builds a visible text stamp
    without a template; an empty template with visibility omitted keeps the
    legacy invisible behavior.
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

    if position_id == PositionPreference.CUSTOM.value:
        if custom_position is None:
            raise ValueError("CUSTOM position preference requires custom_position")
        preference = PositionPreference.CUSTOM
        resolved_custom = custom_position
    else:
        preference = coerce_named_preference(position_id)
        resolved_custom = None

    if normalized_template:
        properties = get_template_properties(normalized_template)
        if properties is not None:
            template_width, template_height, template_has_qr = properties
            resolved_width = _positive_float_or(width_mm, template_width)
            resolved_height = _positive_float_or(height_mm, template_height)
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


def get_template_properties(
    template_name: str,
    *,
    loader: Any = None,
) -> tuple[float, float, bool] | None:
    """Return ``(width_mm, height_mm, has_qr_layer)`` for a loadable template.

    Missing, unreadable or invalid templates return ``None`` so callers can
    fall back gracefully without raising.
    """
    if not isinstance(template_name, str):
        return None
    normalized = _normalize_template_name(template_name)
    if not normalized:
        return None
    try:
        if loader is None:
            from pdfsigner.core.signature import load_template

            template = load_template(normalized)
        else:
            template = loader(normalized)
    except Exception as exc:
        logger.debug(f"Could not load template '{normalized}': {exc}")
        return None
    if template is None:
        return None
    width = _optional_positive_float(getattr(template, "width_mm", None))
    height = _optional_positive_float(getattr(template, "height_mm", None))
    if width is None or height is None:
        return None
    layers = getattr(template, "layers", None) or []
    has_qr = any(getattr(layer, "type", None) == "qr" for layer in layers)
    return width, height, has_qr


def appearance_from_settings(
    settings: Any,
    *,
    visible: bool | None = None,
    page: str | int | None = None,
    qr_enabled: bool | None = None,
    template: str | None = None,
    position: Any = None,
    width_mm: float | None = None,
    height_mm: float | None = None,
    image_path: Path | None = None,
) -> SignatureAppearance:
    """Resolve a ``SignatureAppearance`` from settings and explicit overrides.

    ``default_visible`` is the master visibility switch. When a template is
    selected it owns layout, dimensions and image; its own QR layer is kept
    and a raw ``qr_enabled`` preference overlays templates without one.
    Explicit size/position/page/visibility/QR overrides take precedence, while
    an explicit ``image_path`` only applies to template-less text stamps.
    """
    from pdfsigner.core.signer.pdf_signer import SignatureAppearance

    raw_template = template if template is not None else getattr(settings, "signature_template", "")
    template_name = _normalize_template_name(raw_template)

    explicit_width = _optional_positive_float(width_mm)
    explicit_height = _optional_positive_float(height_mm)
    explicit_image = _coerce_path(image_path)
    image_override_provided = image_path is not None
    qr_override = None if qr_enabled is None else bool(qr_enabled)

    settings_width = _positive_float_or(
        getattr(settings, "signature_width_mm", None),
        _DEFAULT_WIDTH_MM,
    )
    settings_height = _positive_float_or(
        getattr(settings, "signature_height_mm", None),
        _DEFAULT_HEIGHT_MM,
    )
    settings_image = _coerce_path(getattr(settings, "signature_image_path", None))
    settings_qr = _coerce_bool(getattr(settings, "qr_enabled", False))

    if visible is not None:
        resolved_visible = bool(visible)
    elif hasattr(settings, "default_visible"):
        resolved_visible = _coerce_bool(getattr(settings, "default_visible"))
    else:
        # Minimal test/user settings objects without the field keep the legacy
        # implication that a configured template or QR stamp is visible.
        resolved_visible = bool(template_name or settings_qr)

    resolved_page = (
        _coerce_page(page)
        if page is not None
        else _coerce_page(getattr(settings, "default_page", None))
    )

    template_props = get_template_properties(template_name) if template_name else None
    if template_props is not None:
        template_width, template_height, template_has_qr = template_props
        resolved_width = explicit_width if explicit_width is not None else template_width
        resolved_height = explicit_height if explicit_height is not None else template_height
        resolved_qr = (
            True if template_has_qr else (qr_override if qr_override is not None else settings_qr)
        )
        # A selected template owns its image/layout; raw image settings only
        # apply to template-less text stamps (an explicit image_path override is
        # likewise ignored while a template is active).
        resolved_image = None
    else:
        resolved_width = explicit_width if explicit_width is not None else settings_width
        resolved_height = explicit_height if explicit_height is not None else settings_height
        resolved_qr = qr_override if qr_override is not None else settings_qr
        resolved_image = explicit_image if image_override_provided else settings_image

    raw_qr_position = getattr(settings, "qr_position", "left")
    resolved_qr_position = raw_qr_position if raw_qr_position in ("left", "right") else "left"

    raw_position = (
        position if position is not None else getattr(settings, "signature_position", None)
    )

    return SignatureAppearance(
        visible=resolved_visible,
        template=template_name,
        page=resolved_page,
        width_mm=resolved_width,
        height_mm=resolved_height,
        position_preference=_coerce_position(raw_position),
        image_path=resolved_image,
        qr_enabled=resolved_qr,
        qr_position=resolved_qr_position,
    )
