"""Per-file batch signing plan with safe target resolution and label anchoring.

Resolves each input PDF independently (never as a batch-wide intersection):

- exactly one usable existing ``/Sig`` field -> ``target="field"``
- multiple usable existing fields -> ``status="needs_choice"``
- no existing signature fields -> ``target="new"`` (visible placement from a
  multilingual label anchor or free-space fallback, or invisible without a
  placement)
- existing rejected/filled/locked/seeded fields, encrypted documents without a
  usable password, missing permission, unreadable/missing files and similar
  problems -> ``target="blocked"`` with explicit reasons; never a silent
  fallback to creating a new field

The plan never stores PDF passwords. Callers pass them to
:func:`build_signing_plan` for inspection and again as ``auth`` to
:meth:`BatchManager.sign_plan` for execution.
"""

from __future__ import annotations

import math
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pdfsigner.core.pdf_analyzer.label_anchor import find_new_field_placement
from pdfsigner.core.pdf_analyzer.page_geometry import pdf_box_to_display_rect
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.pdf_security import probe_pdf_access
from pdfsigner.core.security.path_sanitizer import PathTraversalError, sanitize_output_suffix
from pdfsigner.core.signer.output_paths import resolve_output_path
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.signer.signature_fields import (
    SignatureFieldInfo,
    field_has_seed_constraints,
    list_signature_fields,
)
from pdfsigner.exceptions import PDFProtectedError
from pdfsigner.i18n import _

MM_TO_PT = 72.0 / 25.4
REDACTED = "[REDACTED]"

PlacementSource = Literal["field", "label", "free_space", "manual"]
PlanTarget = Literal["field", "new", "blocked"]
PlanStatus = Literal["ready", "needs_choice", "blocked", "skipped"]
OverrideTarget = Literal["auto", "field", "new", "skip"]


def _normalize_rect(rect: Any) -> tuple[float, float, float, float]:
    if not isinstance(rect, (tuple, list)) or len(rect) != 4:
        raise ValueError("Placement rect must contain four numbers")
    values: list[float] = []
    for value in rect:
        if isinstance(value, bool):
            raise ValueError("Placement rect values must be numbers")
        try:
            number = float(value)
        except (TypeError, ValueError) as exc:
            raise ValueError("Placement rect values must be numbers") from exc
        if not math.isfinite(number):
            raise ValueError("Placement rect values must be finite")
        values.append(number)
    x0, x1 = sorted((values[0], values[2]))
    y0, y1 = sorted((values[1], values[3]))
    if x1 - x0 <= 0 or y1 - y0 <= 0:
        raise ValueError("Placement rect must have positive width and height")
    return (x0, y0, x1, y1)


@dataclass(frozen=True)
class Placement:
    """Reviewed placement of a visible signature field in PDF user space."""

    page_index: int
    rect: tuple[float, float, float, float]
    source: PlacementSource

    def __post_init__(self) -> None:
        if isinstance(self.page_index, bool) or not isinstance(self.page_index, int):
            raise ValueError("Placement page_index must be an integer")
        if self.page_index < 0:
            raise ValueError("Placement page_index must be non-negative")
        if self.source not in ("field", "label", "free_space", "manual"):
            raise ValueError("Invalid placement source")
        object.__setattr__(self, "rect", _normalize_rect(self.rect))


@dataclass(frozen=True)
class SigningDefaults:
    """Batch-wide appearance and metadata shared by all plan entries."""

    appearance: SignatureAppearance = field(default_factory=SignatureAppearance)
    reason: str | None = None
    location: str | None = None
    contact_info: str | None = None
    template_override: str | None = None
    embed_ltv: bool | None = None
    output_dir: Path | None = None
    output_suffix: str = "_signed"
    overwrite: bool = False
    add_archive_ts: bool | None = None
    archive_ts_tsa_urls: tuple[str, ...] | None = None
    cert_id: bytes | None = None

    def __post_init__(self) -> None:
        if self.output_dir is not None:
            object.__setattr__(self, "output_dir", Path(self.output_dir))
        if self.archive_ts_tsa_urls is not None:
            object.__setattr__(self, "archive_ts_tsa_urls", tuple(self.archive_ts_tsa_urls))
        if self.cert_id is not None and not isinstance(self.cert_id, (bytes, bytearray)):
            raise TypeError("cert_id must be bytes or None")
        if isinstance(self.cert_id, bytearray):
            object.__setattr__(self, "cert_id", bytes(self.cert_id))


@dataclass(frozen=True)
class SigningPlanOverride:
    """Per-file plan override (pin target/field/placement/skip)."""

    target: OverrideTarget = "auto"
    field_name: str | None = None
    placement: Placement | None = None
    appearance: SignatureAppearance | None = None
    skip: bool = False

    def __post_init__(self) -> None:
        if not isinstance(self.target, str) or self.target not in (
            "auto",
            "field",
            "new",
            "skip",
        ):
            raise ValueError("Invalid signing plan override target")
        if not isinstance(self.skip, bool):
            raise TypeError("signing plan override skip must be a boolean")
        if self.placement is not None and not isinstance(self.placement, Placement):
            raise TypeError("placement must be a Placement or None")
        if self.appearance is not None and not isinstance(self.appearance, SignatureAppearance):
            raise TypeError("appearance must be a SignatureAppearance or None")
        if self.field_name is not None:
            if not isinstance(self.field_name, str):
                raise TypeError("field_name must be a string or None")
            object.__setattr__(self, "field_name", str(self.field_name))


@dataclass(frozen=True)
class SigningPlanEntry:
    """Deterministic per-file resolution of a signing target."""

    input_path: Path
    fingerprint: tuple[int, int]
    target: PlanTarget
    field_name: str | None
    placement: Placement | None
    appearance: SignatureAppearance | None
    status: PlanStatus
    blockers: tuple[str, ...]
    warnings: tuple[str, ...]
    output_hint: Path | None

    @property
    def blocker_codes(self) -> tuple[str, ...]:
        """Stable machine-readable blocker codes (never localized)."""
        raw = getattr(self, "_blocker_codes", ())
        return tuple(str(code) for code in raw if str(code))


@dataclass(frozen=True)
class SigningPlan:
    """Reviewable signing plan for a batch of PDF files."""

    defaults: SigningDefaults
    entries: tuple[SigningPlanEntry, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.entries, tuple):
            object.__setattr__(self, "entries", tuple(self.entries))


def file_fingerprint(path: Path | str) -> tuple[int, int]:
    """Return ``(size_bytes, mtime_ns)`` or ``(0, 0)`` when unavailable."""
    try:
        stat = Path(path).stat()
        return (int(stat.st_size), int(stat.st_mtime_ns))
    except OSError:
        return (0, 0)


def redact_secret(message: Any, *secrets: str | None) -> str:
    """Replace any supplied secret values in an error message."""
    text = str(message)
    for secret in secrets:
        if secret:
            text = text.replace(str(secret), REDACTED)
    return text


def _case_insensitive_platform() -> bool:
    """Return True only on platforms whose path APIs normally fold case."""
    return os.name == "nt" or sys.platform == "darwin"


def path_lookup_key(path: Path | str) -> str:
    """Return a platform-appropriate canonical key for per-file maps.

    Resolves the path to an absolute path and applies ``os.path.normcase``.
    Case folding is applied only on case-insensitive desktop platforms
    (Windows/macOS) so distinct files such as ``A.pdf`` and ``a.pdf`` on Linux
    never share passwords or overrides.
    """
    try:
        resolved = Path(path).resolve()
    except (OSError, TypeError, ValueError):
        try:
            resolved = Path(os.path.abspath(os.fspath(path)))
        except (TypeError, ValueError) as exc:
            raise TypeError("Path key must be a path-like value") from exc
    key = os.path.normcase(str(resolved))
    if _case_insensitive_platform():
        key = key.casefold()
    return key


def _path_key(path: Path | str) -> str:
    return path_lookup_key(path)


def _dedupe(messages: list[str]) -> tuple[str, ...]:
    seen: set[str] = set()
    result: list[str] = []
    for message in messages:
        text = str(message).strip()
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return tuple(result)


def _coerce_placement(value: Any) -> Placement:
    if isinstance(value, Placement):
        return value
    if isinstance(value, Mapping):
        unknown = set(value) - {"page_index", "rect", "source"}
        if unknown:
            raise ValueError(f"Unknown placement keys: {sorted(map(str, unknown))}")
        try:
            return Placement(
                page_index=value["page_index"],
                rect=tuple(value["rect"]),
                source=value.get("source", "manual"),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError(f"Invalid placement override: {exc}") from exc
    raise ValueError("placement must be a Placement or mapping")


def _coerce_override(value: Any) -> SigningPlanOverride:
    if isinstance(value, SigningPlanOverride):
        return value
    if not isinstance(value, Mapping):
        raise ValueError("Signing plan overrides must be SigningPlanOverride or mappings")
    allowed = {"target", "action", "skip", "field_name", "placement", "appearance"}
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"Unknown override keys: {sorted(map(str, unknown))}")
    raw_target = value.get("target", value.get("action", "auto"))
    if raw_target is None:
        raw_target = "auto"
    if not isinstance(raw_target, str):
        raise ValueError("override target must be a string")
    if "skip" in value and not isinstance(value["skip"], bool):
        raise ValueError("override skip must be a boolean")
    skip = value.get("skip", False)
    if skip and raw_target == "auto":
        raw_target = "skip"
    if "field_name" in value and value["field_name"] is not None:
        if not isinstance(value["field_name"], str):
            raise ValueError("override field_name must be a string or None")
    placement = value.get("placement")
    if placement is not None:
        placement = _coerce_placement(placement)
    appearance = value.get("appearance")
    if appearance is not None and not isinstance(appearance, SignatureAppearance):
        raise ValueError("override appearance must be a SignatureAppearance or None")
    try:
        return SigningPlanOverride(
            target=raw_target,  # type: ignore[arg-type]
            field_name=value.get("field_name"),
            placement=placement,
            appearance=appearance,
            skip=skip,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError(f"Invalid signing plan override: {exc}") from exc


def _normalize_password_map(
    passwords: Mapping[Any, str] | None,
    target: dict[str, str] | None = None,
) -> dict[str, str]:
    normalized = target if target is not None else {}
    if not passwords:
        return normalized
    for key, value in passwords.items():
        try:
            normalized[_path_key(key)] = value
        except (TypeError, ValueError):
            continue
    return normalized


def _normalize_override_map(
    overrides: Mapping[Any, Any] | None,
) -> dict[str, SigningPlanOverride]:
    if overrides is None:
        return {}
    if not isinstance(overrides, Mapping):
        raise ValueError("overrides must be a mapping keyed by input path")
    normalized: dict[str, SigningPlanOverride] = {}
    for key, value in overrides.items():
        try:
            normalized[path_lookup_key(key)] = _coerce_override(value)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Invalid signing plan override for {key!r}: {exc}") from exc
    return normalized


def _valid_suffix(suffix: Any) -> str:
    if not isinstance(suffix, str) or not suffix:
        return "_signed"
    try:
        return sanitize_output_suffix(suffix)
    except PathTraversalError as exc:
        raise ValueError(str(exc)) from exc


def _candidate_filename(stem: str, suffix: str, extension: str, index: int) -> str:
    base = f"{stem}{suffix}" if index == 1 else f"{stem}{suffix} ({index})"
    return f"{base}{extension}"


def _output_hint(
    input_path: Path,
    defaults: SigningDefaults,
    reserved: set[str],
) -> Path:
    suffix = _valid_suffix(defaults.output_suffix)
    output_dir = defaults.output_dir
    if output_dir is not None:
        output_dir = Path(output_dir).expanduser()
        if output_dir.exists() and not output_dir.is_dir():
            raise ValueError(f"Output directory is not a directory: {output_dir}")
        if not output_dir.exists():
            # Do not create directories while planning; no files can collide
            # in a directory that does not exist yet.
            base_candidate = output_dir / _candidate_filename(
                input_path.stem, suffix, input_path.suffix, 1
            )
            if _same_path(base_candidate, input_path):
                raise ValueError("Output path must be different from input path")
            if defaults.overwrite:
                candidate = base_candidate
            else:
                index = 1
                while True:
                    candidate = output_dir / _candidate_filename(
                        input_path.stem, suffix, input_path.suffix, index
                    )
                    if _same_path(candidate, input_path):
                        raise ValueError("Output path must be different from input path")
                    if _path_key(candidate) not in reserved:
                        break
                    index += 1
            reserved.add(_path_key(candidate))
            return candidate
    candidate = resolve_output_path(
        input_path,
        suffix,
        overwrite=defaults.overwrite,
        reserved=reserved,
        output_dir=output_dir,
    )
    reserved.add(_path_key(candidate))
    return candidate


def _same_path(first: Path, second: Path) -> bool:
    try:
        if first.resolve(strict=False) == second.resolve(strict=False):
            return True
    except OSError:
        pass
    return os.path.abspath(os.fspath(first)) == os.path.abspath(os.fspath(second))


def _field_plain_name(info: SignatureFieldInfo) -> str:
    return str(info.name)


def _field_blocker(info: SignatureFieldInfo) -> str | None:
    name = _field_plain_name(info)
    if info.rejection_reason:
        return _("Field '{}': {}").format(name, info.rejection_reason)
    if field_has_seed_constraints(info):
        return _(
            "Field '{}' has seed value constraints (/SV) that require explicit handling"
        ).format(name)
    if info.page_index is None or info.rect is None:
        return _("Field '{}' has no attached widget geometry").format(name)
    try:
        _normalize_rect(info.rect)
    except ValueError as exc:
        return _("Field '{}' has invalid widget geometry: {}").format(name, exc)
    return None


def _field_blocker_code(info: SignatureFieldInfo) -> str:
    """Return a stable machine-readable code for a blocked field, if any."""
    if info.rejection_reason:
        return "field_rejected"
    if field_has_seed_constraints(info):
        return "field_seed"
    if info.page_index is None or info.rect is None:
        return "field_geometry"
    try:
        _normalize_rect(info.rect)
    except ValueError:
        return "field_geometry"
    return ""


def _field_placement(info: SignatureFieldInfo) -> Placement | None:
    if info.page_index is None or info.rect is None:
        return None
    try:
        return Placement(page_index=info.page_index, rect=info.rect, source="field")
    except ValueError:
        return None


def _permission_blocker(can_fill: bool, can_create: bool, *, create_new: bool) -> str | None:
    if create_new:
        if can_create:
            return None
        return _(
            "PDF permissions do not allow creating a new signature field; use the owner password"
        )
    if can_fill:
        return None
    return _(
        "PDF permissions do not allow filling an existing signature field; use the owner password"
    )


def _permission_blocker_code(*, create_new: bool) -> str:
    return "permission_create" if create_new else "permission_fill"


def _signature_dimensions_pt(appearance: SignatureAppearance) -> tuple[float, float]:
    try:
        width_mm = float(appearance.width_mm)
        height_mm = float(appearance.height_mm)
    except (TypeError, ValueError) as exc:
        raise ValueError("Invalid signature dimensions") from exc
    if (
        not math.isfinite(width_mm)
        or not math.isfinite(height_mm)
        or width_mm <= 0
        or height_mm <= 0
    ):
        raise ValueError("Invalid signature dimensions")
    return (width_mm * MM_TO_PT, height_mm * MM_TO_PT)


def _placement_bounds_error(
    path: Path,
    password: str | None,
    placement: Placement,
) -> tuple[str, str] | None:
    """Validate placement page index and page bounds for a PDF."""
    import fitz

    doc = fitz.open(str(path))
    try:
        if getattr(doc, "needs_pass", False):
            if not doc.authenticate(password or ""):
                if password is None:
                    return "password_required", _("PDF is encrypted and requires a password")
                return "password_incorrect", _("Incorrect PDF password")
        page_count = int(len(doc))
        if placement.page_index >= page_count:
            return (
                "placement_out_of_bounds",
                _("Placement page index {} is out of range ({} pages)").format(
                    placement.page_index, page_count
                ),
            )
        page = doc[placement.page_index]
        display = pdf_box_to_display_rect(page, placement.rect)
        width = float(page.rect.width)
        height = float(page.rect.height)
        tolerance = 1.0
        if (
            display[0] < -tolerance
            or display[1] < -tolerance
            or display[2] > width + tolerance
            or display[3] > height + tolerance
        ):
            return (
                "placement_out_of_bounds",
                _("Placement rectangle is outside the page bounds"),
            )
        return None
    finally:
        doc.close()


def _resolve_new_placement(
    path: Path,
    password: str | None,
    appearance: SignatureAppearance,
    override: SigningPlanOverride | None,
    warnings: list[str],
) -> tuple[Placement | None, str | None]:
    """Return ``(placement, blocker)`` for a new signature field target."""
    if not appearance.visible:
        if override is not None and override.placement is not None:
            warnings.append(_("Manual placement ignored for invisible signature"))
        return None, None

    if override is not None and override.placement is not None:
        placement = override.placement
        try:
            bounds_error = _placement_bounds_error(path, password, placement)
        except PDFProtectedError as exc:
            return None, redact_secret(exc, password)
        except Exception as exc:
            return None, _("PDF could not be read for placement validation: {}").format(
                redact_secret(exc, password)
            )
        if bounds_error is not None:
            return None, bounds_error[1]
        return placement, None

    try:
        width_pt, height_pt = _signature_dimensions_pt(appearance)
    except ValueError as exc:
        return None, redact_secret(exc, password)

    custom_raw = getattr(appearance, "custom_position", None)
    custom_position = (
        custom_raw if appearance.position_preference is PositionPreference.CUSTOM else None
    )
    try:
        result = find_new_field_placement(
            path,
            width_pt=width_pt,
            height_pt=height_pt,
            page_spec=appearance.page,
            position_preference=appearance.position_preference,
            custom_position=custom_position,
            password=password,
        )
    except PDFProtectedError as exc:
        return None, redact_secret(exc, password)
    except Exception as exc:
        return None, _("Could not determine signature placement: {}").format(
            redact_secret(exc, password)
        )

    warnings.extend(result.warnings)
    try:
        placement = Placement(
            page_index=result.page_index,
            rect=result.rect,
            source=result.source,
        )
    except ValueError as exc:
        return None, _("Resolved placement is invalid: {}").format(redact_secret(exc, password))
    return placement, None


def _blocked_entry(
    path: Path,
    fingerprint: tuple[int, int],
    blockers: list[str],
    warnings: list[str],
    appearance: SignatureAppearance | None = None,
    status: PlanStatus = "blocked",
    blocker_codes: list[str] | None = None,
) -> SigningPlanEntry:
    codes = _dedupe(blocker_codes or [])
    entry = SigningPlanEntry(
        input_path=path,
        fingerprint=fingerprint,
        target="blocked",
        field_name=None,
        placement=None,
        appearance=appearance,
        status=status,
        blockers=_dedupe(blockers),
        warnings=_dedupe(warnings),
        output_hint=None,
    )
    object.__setattr__(entry, "_blocker_codes", tuple(str(code) for code in codes))
    return entry


def _build_entry(
    input_path: Path,
    password: str | None,
    defaults: SigningDefaults,
    override: SigningPlanOverride | None,
    reserved_hints: set[str],
) -> SigningPlanEntry:
    path = Path(input_path)
    fingerprint = file_fingerprint(path)
    blockers: list[str] = []
    blocker_codes: list[str] = []
    warnings: list[str] = []
    skip_requested = bool(override and (override.skip or override.target == "skip"))
    effective_appearance = (
        override.appearance
        if override is not None and override.appearance is not None
        else defaults.appearance
    )
    if effective_appearance is None:
        effective_appearance = SignatureAppearance()

    if not path.exists():
        return _blocked_entry(
            path,
            fingerprint,
            [_("File not found: {}").format(path)],
            warnings,
            status="skipped" if skip_requested else "blocked",
            blocker_codes=["file_missing"],
        )
    if not path.is_file():
        return _blocked_entry(
            path,
            fingerprint,
            [_("Path is not a regular file: {}").format(path)],
            warnings,
            status="skipped" if skip_requested else "blocked",
            blocker_codes=["not_regular_file"],
        )

    access = probe_pdf_access(path, password, read_only=True)
    if access.state in ("password_required", "password_incorrect"):
        if access.state == "password_required":
            message = _("PDF is encrypted and requires a password")
        else:
            message = _("Incorrect PDF password")
        return _blocked_entry(
            path,
            fingerprint,
            [message],
            warnings,
            status="skipped" if skip_requested else "blocked",
            blocker_codes=[access.state],
        )
    if access.state == "unsupported":
        detail = redact_secret(access.detail or _("unsupported security handler"), password)
        return _blocked_entry(
            path,
            fingerprint,
            [_("Unsupported PDF encryption: {}").format(detail)],
            warnings,
            status="skipped" if skip_requested else "blocked",
            blocker_codes=["unsupported_encryption"],
        )
    if access.state != "ok":
        detail = redact_secret(access.detail or _("invalid PDF structure"), password)
        return _blocked_entry(
            path,
            fingerprint,
            [_("PDF is unreadable or corrupt: {}").format(detail)],
            warnings,
            status="skipped" if skip_requested else "blocked",
            blocker_codes=["pdf_unreadable"],
        )

    try:
        fields = list_signature_fields(path, password=password)
    except PDFProtectedError as exc:
        return _blocked_entry(
            path,
            fingerprint,
            [redact_secret(exc, password)],
            warnings,
            status="skipped" if skip_requested else "blocked",
            blocker_codes=["pdf_unreadable"],
        )
    except Exception as exc:
        return _blocked_entry(
            path,
            fingerprint,
            [_("PDF is unreadable or corrupt: {}").format(redact_secret(exc, password))],
            warnings,
            status="skipped" if skip_requested else "blocked",
            blocker_codes=["pdf_unreadable"],
        )

    can_fill = access.can_fill_existing_field is True
    can_create = access.can_create_new_field is True

    target: PlanTarget = "blocked"
    status: PlanStatus = "blocked"
    field_name: str | None = None
    placement: Placement | None = None
    entry_appearance: SignatureAppearance | None = None

    if override is not None and override.target == "field" and override.placement is not None:
        blockers.append(
            _(
                "Manual placement cannot be combined with target 'field'; "
                "existing fields keep their geometry"
            )
        )
        blocker_codes.append("manual_placement_field_conflict")
        status = "skipped" if skip_requested else "blocked"
        return _blocked_entry(
            path,
            fingerprint,
            blockers,
            warnings,
            status=status,
            blocker_codes=blocker_codes,
        )

    force_new = bool(override and override.target == "new")
    requested_field_name = override.field_name if override is not None else None
    if (
        override is not None
        and override.target == "auto"
        and requested_field_name is None
        and override.placement is not None
    ):
        force_new = True
    if override is not None and override.target == "new" and requested_field_name is not None:
        warnings.append(_("Field name override ignored because target is 'new'"))
        requested_field_name = None

    if force_new:
        if fields:
            warnings.append(_("Creating a new field although the PDF has existing fields"))
        permission_error = _permission_blocker(can_fill, can_create, create_new=True)
        if permission_error:
            blockers.append(permission_error)
            blocker_codes.append(_permission_blocker_code(create_new=True))
        else:
            placement, placement_error = _resolve_new_placement(
                path, password, effective_appearance, override, warnings
            )
            if placement_error:
                blockers.append(placement_error)
                blocker_codes.append("placement_error")
            else:
                target = "new"
                status = "ready"
                entry_appearance = effective_appearance
    elif requested_field_name is not None:
        field_name = requested_field_name
        matching = next(
            (info for info in fields if _field_plain_name(info) == requested_field_name),
            None,
        )
        if matching is None:
            blockers.append(_("Signature field '{}' not found in PDF").format(field_name))
            blocker_codes.append("field_not_found")
            field_name = None
        else:
            blocker = _field_blocker(matching)
            if blocker:
                blockers.append(blocker)
                field_code = _field_blocker_code(matching)
                if field_code:
                    blocker_codes.append(field_code)
                field_name = None
            else:
                permission_error = _permission_blocker(can_fill, can_create, create_new=False)
                if permission_error:
                    blockers.append(permission_error)
                    blocker_codes.append(_permission_blocker_code(create_new=False))
                    field_name = None
                else:
                    placement = _field_placement(matching)
                    if placement is None:  # pragma: no cover - guarded by _field_blocker
                        blockers.append(
                            _("Field '{}' has no usable widget geometry").format(
                                _field_plain_name(matching)
                            )
                        )
                        blocker_codes.append("field_geometry")
                        field_name = None
                    else:
                        target = "field"
                        status = "ready"
                        field_name = _field_plain_name(matching)
                        entry_appearance = effective_appearance
    elif not fields:
        permission_error = _permission_blocker(can_fill, can_create, create_new=True)
        if override is not None and override.target == "field":
            blockers.append(_("No usable signature fields are available"))
            blocker_codes.append("no_usable_fields")
        elif permission_error:
            blockers.append(permission_error)
            blocker_codes.append(_permission_blocker_code(create_new=True))
        else:
            placement, placement_error = _resolve_new_placement(
                path, password, effective_appearance, override, warnings
            )
            if placement_error:
                blockers.append(placement_error)
                blocker_codes.append("placement_error")
            else:
                target = "new"
                status = "ready"
                entry_appearance = effective_appearance
    else:
        usable = [(info, _field_blocker(info)) for info in fields]
        usable_fields = [info for info, blocker in usable if blocker is None]
        if len(usable_fields) == 1:
            info = usable_fields[0]
            permission_error = _permission_blocker(can_fill, can_create, create_new=False)
            if permission_error:
                blockers.append(permission_error)
                blocker_codes.append(_permission_blocker_code(create_new=False))
            else:
                placement = _field_placement(info)
                if placement is None:  # pragma: no cover - guarded by _field_blocker
                    blockers.append(
                        _("Field '{}' has no usable widget geometry").format(
                            _field_plain_name(info)
                        )
                    )
                    blocker_codes.append("field_geometry")
                else:
                    target = "field"
                    status = "ready"
                    field_name = _field_plain_name(info)
                    entry_appearance = effective_appearance
        elif len(usable_fields) > 1:
            permission_error = _permission_blocker(can_fill, can_create, create_new=False)
            if permission_error:
                blockers.append(permission_error)
                blocker_codes.append(_permission_blocker_code(create_new=False))
            else:
                names = ", ".join(_field_plain_name(info) for info in usable_fields)
                target = "field"
                status = "needs_choice"
                entry_appearance = effective_appearance
                blockers.append(_("Multiple usable signature fields available: {}").format(names))
                blocker_codes.append("multiple_usable_fields")
        else:
            target = "blocked"
            status = "blocked"
            for info, blocker in usable:
                if blocker:
                    blockers.append(blocker)
                    field_code = _field_blocker_code(info)
                    if field_code:
                        blocker_codes.append(field_code)
            if not can_fill:
                permission_error = _permission_blocker(can_fill, can_create, create_new=False)
                if permission_error:
                    blockers.append(permission_error)
                    blocker_codes.append(_permission_blocker_code(create_new=False))

    if skip_requested:
        status = "skipped"

    if status == "blocked":
        target = "blocked"
        entry_appearance = None
        field_name = None
        placement = None

    output_hint: Path | None = None
    if target != "blocked":
        try:
            output_hint = _output_hint(path, defaults, reserved_hints)
        except Exception as exc:
            blockers.append(
                _("Could not resolve output path: {}").format(redact_secret(exc, password))
            )
            blocker_codes.append("output_path_error")
            target = "blocked"
            status = "blocked"
            field_name = None
            placement = None
            entry_appearance = None
            output_hint = None

    entry = SigningPlanEntry(
        input_path=path,
        fingerprint=fingerprint,
        target=target,
        field_name=field_name,
        placement=placement,
        appearance=entry_appearance,
        status=status,
        blockers=_dedupe(blockers),
        warnings=_dedupe(warnings),
        output_hint=output_hint,
    )
    object.__setattr__(entry, "_blocker_codes", tuple(str(code) for code in _dedupe(blocker_codes)))
    return entry


def build_signing_plan(
    files: Any,
    passwords: Mapping[Any, str] | None,
    defaults: SigningDefaults,
    overrides: Mapping[Any, Any] | None = None,
) -> SigningPlan:
    """Build a per-file signing plan without storing any password.

    Args:
        files: Iterable of PDF paths (``Path`` or ``str``).
        passwords: Optional per-file PDF passwords keyed by path.
        defaults: Shared appearance/metadata/output configuration.
        overrides: Optional per-file :class:`SigningPlanOverride` (or dict)
            keyed by path.

    Returns:
        A frozen :class:`SigningPlan` with one entry per input file, in order.
    """
    if not isinstance(defaults, SigningDefaults):
        raise TypeError("defaults must be a SigningDefaults instance")
    override_map = _normalize_override_map(overrides)
    reserved_hints: set[str] = set()
    entries: list[SigningPlanEntry] = []
    password_map: dict[str, str] = {}
    password: str | None = None
    try:
        _normalize_password_map(passwords, password_map)
        raw_files = [files] if isinstance(files, (str, Path)) else list(files)
        for raw_path in raw_files:
            path = Path(raw_path)
            key = path_lookup_key(path)
            password = password_map.get(key)
            override = override_map.get(key)
            entries.append(_build_entry(path, password, defaults, override, reserved_hints))
            password = None
    finally:
        # Do not keep references to passwords after planning, including on
        # exceptions raised while normalizing/iterating/building entries.
        password = None
        password_map.clear()
    return SigningPlan(defaults=defaults, entries=tuple(entries))


@dataclass(frozen=True)
class PlanRevalidationResult:
    """Structured result of revalidating a plan entry before signing."""

    ok: bool
    code: str
    message: str = ""


def revalidate_plan_entry(
    entry: SigningPlanEntry,
    password: str | None = None,
) -> PlanRevalidationResult:
    """Revalidate a plan entry fingerprint, auth, permissions and target."""
    if not entry.input_path.exists():
        return PlanRevalidationResult(False, "file_missing", _("File no longer exists"))
    current_fingerprint = file_fingerprint(entry.input_path)
    if current_fingerprint != entry.fingerprint:
        return PlanRevalidationResult(
            False,
            "file_changed",
            _("File changed since the signing plan was created"),
        )
    if entry.target == "blocked":
        return PlanRevalidationResult(False, "blocked_target", _("Signing target is blocked"))
    if entry.target not in ("field", "new"):
        return PlanRevalidationResult(False, "unknown_target", _("Unknown signing plan target"))

    access = probe_pdf_access(entry.input_path, password, read_only=True)
    if access.state in ("password_required", "password_incorrect"):
        if access.state == "password_required":
            message = _("PDF is encrypted and requires a password")
        else:
            message = _("Incorrect PDF password")
        return PlanRevalidationResult(False, access.state, message)
    if access.state == "unsupported":
        detail = redact_secret(access.detail or _("unsupported security handler"), password)
        return PlanRevalidationResult(
            False,
            "unsupported_encryption",
            _("Unsupported PDF encryption: {}").format(detail),
        )
    if access.state != "ok":
        detail = redact_secret(access.detail or _("invalid PDF structure"), password)
        return PlanRevalidationResult(
            False,
            "pdf_unreadable",
            _("PDF is unreadable or corrupt: {}").format(detail),
        )

    if entry.target == "field":
        if not entry.field_name:
            return PlanRevalidationResult(
                False,
                "missing_field_name",
                _("Signing plan entry has no field name"),
            )
        try:
            fields = list_signature_fields(entry.input_path, password=password)
        except PDFProtectedError as exc:
            return PlanRevalidationResult(False, "pdf_error", redact_secret(exc, password))
        except Exception as exc:
            return PlanRevalidationResult(
                False,
                "pdf_unreadable",
                _("PDF could not be read for target revalidation: {}").format(
                    redact_secret(exc, password)
                ),
            )
        info = next(
            (item for item in fields if _field_plain_name(item) == entry.field_name),
            None,
        )
        if info is None:
            return PlanRevalidationResult(
                False,
                "field_missing",
                _("Signature field '{}' is no longer available").format(entry.field_name),
            )
        blocker = _field_blocker(info)
        if blocker:
            return PlanRevalidationResult(False, "field_blocked", blocker)
        if access.can_fill_existing_field is not True:
            return PlanRevalidationResult(
                False,
                "permission_denied",
                _(
                    "PDF permissions do not allow filling an existing signature field; "
                    "use the owner password"
                ),
            )
        return PlanRevalidationResult(True, "ok", "")

    # target == "new"
    if access.can_create_new_field is not True:
        return PlanRevalidationResult(
            False,
            "permission_denied",
            _(
                "PDF permissions do not allow creating a new signature field; "
                "use the owner password"
            ),
        )
    if entry.appearance is not None and entry.appearance.visible and entry.placement is None:
        return PlanRevalidationResult(
            False,
            "placement_missing",
            _("Visible new signature target has no placement"),
        )
    if entry.placement is not None:
        try:
            bounds_error = _placement_bounds_error(entry.input_path, password, entry.placement)
        except PDFProtectedError as exc:
            return PlanRevalidationResult(False, "pdf_error", redact_secret(exc, password))
        except Exception as exc:
            return PlanRevalidationResult(
                False,
                "pdf_unreadable",
                _("PDF could not be read for placement validation: {}").format(
                    redact_secret(exc, password)
                ),
            )
        if bounds_error is not None:
            code, message = bounds_error
            return PlanRevalidationResult(False, code, message)
    return PlanRevalidationResult(True, "ok", "")


def verify_plan_entry_before_signing(
    entry: SigningPlanEntry,
    password: str | None = None,
) -> str | None:
    """Revalidate an entry fingerprint and target before signing.

    Returns a failure reason string when the plan entry is stale or its target
    is no longer signable; returns ``None`` when it is safe to proceed.
    """
    result = revalidate_plan_entry(entry, password=password)
    return None if result.ok else result.message


__all__ = [
    "Placement",
    "PlanRevalidationResult",
    "REDACTED",
    "SigningDefaults",
    "SigningPlan",
    "SigningPlanEntry",
    "SigningPlanOverride",
    "build_signing_plan",
    "file_fingerprint",
    "path_lookup_key",
    "redact_secret",
    "revalidate_plan_entry",
    "verify_plan_entry_before_signing",
]
