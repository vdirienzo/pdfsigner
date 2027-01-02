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
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from pdfsigner.core.pdf_analyzer.label_anchor import find_new_field_placement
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
        if self.target not in ("auto", "field", "new", "skip"):
            raise ValueError("Invalid signing plan override target")
        if self.placement is not None and not isinstance(self.placement, Placement):
            raise TypeError("placement must be a Placement or None")
        if self.appearance is not None and not isinstance(self.appearance, SignatureAppearance):
            raise TypeError("appearance must be a SignatureAppearance or None")
        if self.field_name is not None:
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


def _path_key(path: Path | str) -> str:
    try:
        resolved = Path(path).resolve()
    except OSError:
        resolved = Path(os.path.abspath(os.fspath(path)))
    return os.path.normcase(str(resolved)).casefold()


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
        return Placement(
            page_index=value["page_index"],
            rect=tuple(value["rect"]),
            source=value.get("source", "manual"),
        )
    raise TypeError("placement must be a Placement or mapping")


def _coerce_override(value: Any) -> SigningPlanOverride:
    if isinstance(value, SigningPlanOverride):
        return value
    if not isinstance(value, Mapping):
        raise TypeError("Signing plan overrides must be SigningPlanOverride or mappings")
    raw_target = value.get("target", value.get("action", "auto"))
    skip = bool(value.get("skip", False))
    if skip and raw_target in (None, "auto"):
        raw_target = "skip"
    target = "auto" if raw_target is None else str(raw_target)
    placement = value.get("placement")
    if placement is not None:
        placement = _coerce_placement(placement)
    return SigningPlanOverride(
        target=target,  # type: ignore[arg-type]
        field_name=value.get("field_name"),
        placement=placement,
        appearance=value.get("appearance"),
        skip=skip,
    )


def _normalize_password_map(passwords: Mapping[Any, str] | None) -> dict[str, str]:
    normalized: dict[str, str] = {}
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
    normalized: dict[str, SigningPlanOverride] = {}
    if not overrides:
        return normalized
    for key, value in overrides.items():
        try:
            normalized[_path_key(key)] = _coerce_override(value)
        except (TypeError, ValueError):
            continue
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


def _pdf_page_count(path: Path, password: str | None) -> int:
    import fitz

    from pdfsigner.core.pdf_security import PDFPasswordRequiredError

    doc = fitz.open(str(path))
    try:
        if getattr(doc, "needs_pass", False) and not doc.authenticate(password or ""):
            raise PDFPasswordRequiredError(path.name)
        return int(len(doc))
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
            page_count = _pdf_page_count(path, password)
        except PDFProtectedError as exc:
            return None, str(exc)
        except Exception as exc:
            return None, _("PDF could not be read for placement validation: {}").format(exc)
        if placement.page_index >= page_count:
            return None, _("Placement page index {} is out of range ({} pages)").format(
                placement.page_index, page_count
            )
        return placement, None

    try:
        width_pt, height_pt = _signature_dimensions_pt(appearance)
    except ValueError as exc:
        return None, str(exc)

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
        return None, str(exc)
    except Exception as exc:
        return None, _("Could not determine signature placement: {}").format(exc)

    warnings.extend(result.warnings)
    try:
        placement = Placement(
            page_index=result.page_index,
            rect=result.rect,
            source=result.source,
        )
    except ValueError as exc:
        return None, _("Resolved placement is invalid: {}").format(exc)
    return placement, None


def _blocked_entry(
    path: Path,
    fingerprint: tuple[int, int],
    blockers: list[str],
    warnings: list[str],
    appearance: SignatureAppearance | None = None,
    status: PlanStatus = "blocked",
) -> SigningPlanEntry:
    return SigningPlanEntry(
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
        )
    if not path.is_file():
        return _blocked_entry(
            path,
            fingerprint,
            [_("Path is not a regular file: {}").format(path)],
            warnings,
            status="skipped" if skip_requested else "blocked",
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
        )
    if access.state == "unsupported":
        detail = access.detail or _("unsupported security handler")
        return _blocked_entry(
            path,
            fingerprint,
            [_("Unsupported PDF encryption: {}").format(detail)],
            warnings,
            status="skipped" if skip_requested else "blocked",
        )
    if access.state != "ok":
        detail = access.detail or _("invalid PDF structure")
        return _blocked_entry(
            path,
            fingerprint,
            [_("PDF is unreadable or corrupt: {}").format(detail)],
            warnings,
            status="skipped" if skip_requested else "blocked",
        )

    try:
        fields = list_signature_fields(path, password=password)
    except PDFProtectedError as exc:
        return _blocked_entry(
            path,
            fingerprint,
            [str(exc)],
            warnings,
            status="skipped" if skip_requested else "blocked",
        )
    except Exception as exc:
        return _blocked_entry(
            path,
            fingerprint,
            [_("PDF is unreadable or corrupt: {}").format(exc)],
            warnings,
            status="skipped" if skip_requested else "blocked",
        )

    can_fill = access.can_fill_existing_field is True
    can_create = access.can_create_new_field is True

    target: PlanTarget = "blocked"
    status: PlanStatus = "blocked"
    field_name: str | None = None
    placement: Placement | None = None
    entry_appearance: SignatureAppearance | None = None

    force_new = bool(override and override.target == "new")
    requested_field_name = override.field_name if override is not None else None
    if (
        override is not None
        and override.target not in ("new", "skip")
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
        else:
            placement, placement_error = _resolve_new_placement(
                path, password, effective_appearance, override, warnings
            )
            if placement_error:
                blockers.append(placement_error)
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
            field_name = None
        else:
            blocker = _field_blocker(matching)
            if blocker:
                blockers.append(blocker)
                field_name = None
            else:
                permission_error = _permission_blocker(can_fill, can_create, create_new=False)
                if permission_error:
                    blockers.append(permission_error)
                    field_name = None
                else:
                    placement = _field_placement(matching)
                    if placement is None:  # pragma: no cover - guarded by _field_blocker
                        blockers.append(
                            _("Field '{}' has no usable widget geometry").format(
                                _field_plain_name(matching)
                            )
                        )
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
        elif permission_error:
            blockers.append(permission_error)
        else:
            placement, placement_error = _resolve_new_placement(
                path, password, effective_appearance, override, warnings
            )
            if placement_error:
                blockers.append(placement_error)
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
            else:
                placement = _field_placement(info)
                if placement is None:  # pragma: no cover - guarded by _field_blocker
                    blockers.append(
                        _("Field '{}' has no usable widget geometry").format(
                            _field_plain_name(info)
                        )
                    )
                else:
                    target = "field"
                    status = "ready"
                    field_name = _field_plain_name(info)
                    entry_appearance = effective_appearance
        elif len(usable_fields) > 1:
            permission_error = _permission_blocker(can_fill, can_create, create_new=False)
            if permission_error:
                blockers.append(permission_error)
            else:
                names = ", ".join(_field_plain_name(info) for info in usable_fields)
                target = "field"
                status = "needs_choice"
                entry_appearance = effective_appearance
                blockers.append(_("Multiple usable signature fields available: {}").format(names))
        else:
            target = "blocked"
            status = "blocked"
            for info, blocker in usable:
                if blocker:
                    blockers.append(blocker)
            if not can_fill:
                permission_error = _permission_blocker(can_fill, can_create, create_new=False)
                if permission_error:
                    blockers.append(permission_error)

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
            blockers.append(_("Could not resolve output path: {}").format(exc))
            target = "blocked"
            status = "blocked"
            field_name = None
            placement = None
            entry_appearance = None
            output_hint = None

    return SigningPlanEntry(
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
    password_map = _normalize_password_map(passwords)
    override_map = _normalize_override_map(overrides)
    reserved_hints: set[str] = set()
    entries: list[SigningPlanEntry] = []
    raw_files = [files] if isinstance(files, (str, Path)) else list(files)
    for raw_path in raw_files:
        path = Path(raw_path)
        key = _path_key(path)
        password = password_map.get(key)
        override = override_map.get(key)
        entries.append(_build_entry(path, password, defaults, override, reserved_hints))
    # Do not keep references to passwords beyond this call.
    password_map.clear()
    return SigningPlan(defaults=defaults, entries=tuple(entries))


def verify_plan_entry_before_signing(
    entry: SigningPlanEntry,
    password: str | None = None,
) -> str | None:
    """Revalidate an entry fingerprint and target before signing.

    Returns a failure reason string when the plan entry is stale or its target
    is no longer signable; returns ``None`` when it is safe to proceed.
    """
    current_fingerprint = file_fingerprint(entry.input_path)
    if not entry.input_path.exists():
        return _("File no longer exists")
    if current_fingerprint != entry.fingerprint:
        return _("File changed since the signing plan was created")
    if entry.target == "blocked":
        return _("Signing target is blocked")
    if entry.target == "field":
        if not entry.field_name:
            return _("Signing plan entry has no field name")
        try:
            fields = list_signature_fields(entry.input_path, password=password)
        except PDFProtectedError as exc:
            return str(exc)
        except Exception as exc:
            return _("PDF could not be read for target revalidation: {}").format(exc)
        info = next(
            (item for item in fields if _field_plain_name(item) == entry.field_name),
            None,
        )
        if info is None:
            return _("Signature field '{}' is no longer available").format(entry.field_name)
        blocker = _field_blocker(info)
        if blocker:
            return blocker
        return None
    if entry.target == "new":
        if entry.appearance is not None and entry.appearance.visible and entry.placement is None:
            return _("Visible new signature target has no placement")
        return None
    return _("Unknown signing plan target")


__all__ = [
    "Placement",
    "SigningDefaults",
    "SigningPlan",
    "SigningPlanEntry",
    "SigningPlanOverride",
    "build_signing_plan",
    "file_fingerprint",
    "verify_plan_entry_before_signing",
]
