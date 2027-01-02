"""Pure signature options helpers shared by the Qt dialogs.

This module contains no Qt imports so the selection semantics can be tested
and reused independently from the presentation layer.
"""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any

from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signature import load_template
from pdfsigner.core.signer.appearance_defaults import (
    TEXT_STAMP_VALUE,
    appearance_from_settings,
    get_template_properties,
)
from pdfsigner.core.signer.appearance_defaults import (
    build_signature_appearance as build_signature_appearance,
)
from pdfsigner.core.signer.appearance_defaults import (
    coerce_named_preference as coerce_named_preference,
)
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.signer.signature_fields import SignatureFieldInfo
from pdfsigner.core.signer.signing_plan import (
    SigningDefaults,
    SigningPlan,
    SigningPlanEntry,
)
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
    plan: SigningPlan | None = None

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


def resolve_template_dimensions(
    template_id: str,
    fallback_width: float,
    fallback_height: float,
) -> tuple[float, float]:
    """Return effective stamp dimensions for a template or fallback defaults."""
    fallback = (float(fallback_width), float(fallback_height))
    if not template_id:
        return fallback
    properties = get_template_properties(template_id, loader=load_template)
    if properties is None:
        return fallback
    template_width, template_height, _has_qr = properties
    return (float(template_width), float(template_height))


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


def plan_defaults_from_settings(
    settings: Any,
    *,
    appearance: SignatureAppearance | None = None,
    template: str | None = None,
    metadata: Mapping[str, str] | None = None,
    overwrite: bool | None = None,
    output_dir: Path | None = None,
    embed_ltv: bool | None = None,
    cert_id: bytes | None = None,
) -> SigningDefaults:
    """Build shared signing-plan defaults from GUI settings and dialog values."""
    resolved = appearance if appearance is not None else appearance_from_settings(settings)
    info = metadata or {}
    raw_template = template if template is not None else getattr(resolved, "template", "")
    template_override = str(raw_template) if isinstance(raw_template, str) else ""
    suffix = getattr(settings, "output_suffix", "_signed")
    if not isinstance(suffix, str) or not suffix:
        suffix = "_signed"
    if overwrite is None:
        raw_overwrite = getattr(settings, "output_overwrite", False)
        overwrite = bool(raw_overwrite) if isinstance(raw_overwrite, bool) else False
    reason = info.get("reason", "")
    location = info.get("location", "")
    contact = info.get("contact_info", "")
    return SigningDefaults(
        appearance=resolved,
        reason=str(reason) if reason else None,
        location=str(location) if location else None,
        contact_info=str(contact) if contact else None,
        template_override=template_override,
        embed_ltv=embed_ltv,
        output_dir=Path(output_dir) if output_dir is not None else None,
        output_suffix=suffix,
        overwrite=bool(overwrite),
        add_archive_ts=None,
        archive_ts_tsa_urls=None,
        cert_id=bytes(cert_id) if cert_id is not None else None,
    )


def plan_predicted_outputs(plan: SigningPlan) -> list[Path]:
    """Return output hints resolved by the plan, in entry order."""
    outputs: list[Path] = []
    for entry in plan.entries:
        if entry.status == "skipped":
            continue
        if entry.output_hint is not None and entry.output_hint not in outputs:
            outputs.append(Path(entry.output_hint))
    return outputs


def _base_output_candidate(plan: SigningPlan, entry: SigningPlanEntry) -> Path | None:
    if entry.output_hint is None:
        return None
    suffix = plan.defaults.output_suffix or "_signed"
    source = Path(entry.input_path)
    candidate = source.with_name(f"{source.stem}{suffix}{source.suffix}")
    if plan.defaults.output_dir is not None:
        candidate = Path(plan.defaults.output_dir).expanduser() / candidate.name
    try:
        if candidate.resolve(strict=False) == source.resolve(strict=False):
            return None
    except OSError:
        if str(candidate) == str(source):
            return None
    return candidate


def plan_output_conflicts(plan: SigningPlan) -> list[Path]:
    """Return existing base output paths that the plan would collide with."""
    conflicts: list[Path] = []
    seen: set[str] = set()
    for entry in plan.entries:
        if entry.status == "skipped" or entry.output_hint is None:
            continue
        base = _base_output_candidate(plan, entry)
        if base is None:
            continue
        try:
            exists = base.exists() or base.is_symlink()
        except OSError:
            exists = False
        if not exists:
            continue
        key = str(base)
        if key not in seen:
            seen.add(key)
            conflicts.append(base)
    return conflicts


def format_plan_target(entry: SigningPlanEntry) -> str:
    """Human-readable target description for the batch plan table."""
    if entry.status == "skipped":
        return _("Skipped")
    if entry.target == "field":
        return entry.field_name or _("Existing field")
    if entry.target == "new":
        return _("New signature field")
    return _("Blocked")


def format_plan_placement(entry: SigningPlanEntry) -> str:
    """Human-readable placement description for the batch plan table."""
    if entry.status == "skipped":
        return "—"
    if entry.target == "field":
        placement = entry.placement
        if placement is None:
            return _("Field '{name}'").format(name=entry.field_name or "?")
        return _("Page {page} · field '{name}'").format(
            page=placement.page_index + 1,
            name=entry.field_name or "?",
        )
    if entry.target == "new":
        placement = entry.placement
        appearance = entry.appearance
        if placement is None:
            if appearance is not None and not appearance.visible:
                return _("Invisible (metadata only)")
            return _("No placement")
        custom = getattr(appearance, "custom_position", None)
        if (
            appearance is not None
            and appearance.position_preference is PositionPreference.CUSTOM
            and isinstance(custom, CustomPosition)
        ):
            return _("Page {page} · Custom position ({x}%, {y}%)").format(
                page=placement.page_index + 1,
                x=round(custom.x * 100),
                y=round(custom.y * 100),
            )
        source_labels = {
            "label": _("Next to label"),
            "free_space": _("Free space"),
            "manual": _("Reviewed placement"),
            "field": _("Field"),
        }
        source = source_labels.get(placement.source, placement.source)
        return _("Page {page} · {source}").format(page=placement.page_index + 1, source=source)
    return "—"


def format_plan_status(entry: SigningPlanEntry) -> str:
    """Human-readable status/reason description for the batch plan table."""
    if entry.status == "skipped":
        reason = "; ".join(entry.blockers)
        if reason:
            return _("Skipped: {reason}").format(reason=reason)
        return _("Skipped")
    if entry.status == "blocked":
        reason = "; ".join(entry.blockers)
        return _("Blocked: {reason}").format(reason=reason) if reason else _("Blocked")
    if entry.status == "needs_choice":
        return _("Needs a choice")
    if entry.status == "ready":
        return _("Ready")
    return entry.status


def intersect_signature_fields(
    field_lists: Sequence[Sequence[SignatureFieldInfo]],
    file_names: Sequence[str] | None = None,
) -> list[SignatureFieldInfo]:
    """Deprecated helper: fields available in every file of a batch.

    Production GUI/CLI/API flows resolve each file independently through the
    signing plan; this helper is kept only for backwards compatibility.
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
