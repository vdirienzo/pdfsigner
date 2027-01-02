"""
signature_fields.py - Discovery and validation of existing signature fields.

Enumerates AcroForm ``/Sig`` fields (including hierarchical names, inherited
flags and titles, seed values, locks and widget geometry) using an
authenticated pyHanko reader.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path

from loguru import logger
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.form_tools import FormFillingError, get_single_field_annot
from pyhanko.pdf_utils.misc import PdfReadError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign.fields import (
    FieldMDPSpec,
    MDPPerm,
    SeedLockDocument,
    SigSeedValueSpec,
    enumerate_sig_fields,
)
from pyhanko.sign.general import SigningError

from pdfsigner.core.pdf_security import authenticate_reader


@dataclass(frozen=True)
class SignatureFieldInfo:
    """Public description of an existing signature form field."""

    name: str
    title: str | None = None
    page_index: int | None = None
    rect: tuple[float, float, float, float] | None = None
    is_signed: bool = False
    is_readonly: bool = False
    is_locked: bool = False
    lock_after_signing: bool = False
    seed_subfilters: tuple[str, ...] = ()
    seed_digests: tuple[str, ...] = ()
    seed_requires_timestamp: bool = False
    seed_locked_document: bool = False
    rejection_reason: str | None = None

    @property
    def has_seed(self) -> bool:
        """True when the field carries a ``/SV`` seed value dictionary.

        Stored as a non-dataclass attribute so the public frozen field list
        remains unchanged while signing plans can block any seed constraints.
        """
        return bool(getattr(self, "_has_seed", False))


@dataclass(frozen=True)
class _PageInfo:
    index: int
    ref_key: tuple[int, int] | None
    obj_id: int
    rotation: int


def _get_resolved(container, key: str):
    """Resolve a dictionary entry safely, returning None when absent."""
    if not isinstance(container, dict) or key not in container:
        return None
    try:
        return container[key]
    except (KeyError, ValueError, TypeError, PdfReadError):
        return None


def _resolve_object(value):
    if isinstance(value, generic.IndirectObject):
        try:
            return value.get_object()
        except (PdfReadError, KeyError, ValueError):
            return None
    return value


def _raw_reference_key(value) -> tuple[int, int] | None:
    if isinstance(value, generic.IndirectObject):
        try:
            return (value.idnum, value.generation)
        except AttributeError:
            ref = getattr(value, "reference", None)
            if ref is not None:
                return (ref.idnum, ref.generation)
    return None


def _to_text(value) -> str | None:
    if value is None:
        return None
    # PDF strings can be text strings (str subclasses) or byte strings
    # (bytes subclasses). Decode bytes before falling back to str(), which
    # would otherwise produce an unhelpful ``"b'...'"`` representation.
    if isinstance(value, (bytes, bytearray)):
        return bytes(value).decode("utf-8", errors="replace") or None
    if isinstance(value, str):
        return str(value) or None
    original = getattr(value, "original_bytes", None)
    if isinstance(original, (bytes, bytearray)):
        return bytes(original).decode("utf-8", errors="replace") or None
    try:
        text = str(value)
    except Exception:
        return None
    return text or None


def _inherited_entry(field: dict, key: str):
    """Walk the /Parent chain and return the first entry for ``key``."""
    current = field
    seen: set[int] = set()
    while isinstance(current, dict) and id(current) not in seen:
        seen.add(id(current))
        value = _get_resolved(current, key)
        if value is not None:
            return value
        parent = _get_resolved(current, "/Parent")
        current = parent if isinstance(parent, dict) else None
    return None


def _parse_rotation(value, inherited: int = 0) -> int:
    if value is None:
        return inherited
    try:
        rotation = int(value) % 360
    except (TypeError, ValueError):
        return inherited
    return rotation if rotation in (0, 90, 180, 270) else 0


def _page_dicts(reader: PdfFileReader) -> tuple[list[_PageInfo], list[dict]]:
    pages: list[_PageInfo] = []
    page_dicts: list[dict] = []

    try:
        pages_root = reader.root.raw_get("/Pages")
    except (KeyError, AttributeError):
        return pages, page_dicts

    def walk(raw_ref, inherited_rotation: int) -> None:
        node = _resolve_object(raw_ref)
        if not isinstance(node, dict):
            return
        rotate_value = _get_resolved(node, "/Rotate")
        rotation = _parse_rotation(rotate_value, inherited_rotation)
        raw_kids = None
        if "/Kids" in node:
            try:
                raw_kids = node.raw_get("/Kids")
            except KeyError:
                raw_kids = None
        kids = _resolve_object(raw_kids) if raw_kids is not None else None
        is_page = str(_get_resolved(node, "/Type") or "") == "/Page" or kids is None
        if is_page:
            pages.append(
                _PageInfo(
                    index=len(pages),
                    ref_key=_raw_reference_key(raw_ref),
                    obj_id=id(node),
                    rotation=rotation,
                )
            )
            page_dicts.append(node)
            return
        if isinstance(kids, generic.ArrayObject):
            for kid in kids:
                walk(kid, rotation)

    walk(pages_root, 0)
    return pages, page_dicts


def _find_page_index_with_dicts(
    pages: list[_PageInfo],
    page_dicts: list[dict],
    annot: dict,
    field: dict,
    widget_ref,
) -> int | None:
    page_raw = None
    if "/P" in annot:
        try:
            page_raw = annot.raw_get("/P")
        except KeyError:
            page_raw = None
    if page_raw is None and "/P" in field:
        try:
            page_raw = field.raw_get("/P")
        except KeyError:
            page_raw = None

    if page_raw is not None:
        ref_key = _raw_reference_key(page_raw)
        if ref_key is not None:
            for page in pages:
                if page.ref_key == ref_key:
                    return page.index
        resolved = _resolve_object(page_raw)
        if isinstance(resolved, dict):
            for page, page_dict in zip(pages, page_dicts, strict=True):
                if page.obj_id == id(resolved) or page_dict is resolved:
                    return page.index

    widget_key = _raw_reference_key(widget_ref)
    annot_id = id(annot)
    for page, page_dict in zip(pages, page_dicts, strict=True):
        if "/Annots" not in page_dict:
            continue
        try:
            raw_annots = page_dict.raw_get("/Annots")
        except KeyError:
            continue
        annots = _resolve_object(raw_annots)
        if not isinstance(annots, generic.ArrayObject):
            continue
        for annot_ref in annots:
            if widget_key is not None and _raw_reference_key(annot_ref) == widget_key:
                return page.index
            resolved = _resolve_object(annot_ref)
            if resolved is annot or (isinstance(resolved, dict) and id(resolved) == annot_id):
                return page.index
    return None


def _parse_rect(annot: dict) -> tuple[tuple[float, float, float, float] | None, str | None]:
    if "/Rect" not in annot:
        return None, "Widget is missing a /Rect rectangle"
    try:
        rect_obj = annot["/Rect"]
    except KeyError:
        return None, "Widget is missing a /Rect rectangle"
    if not isinstance(rect_obj, generic.ArrayObject) or len(rect_obj) != 4:
        return None, "Widget has an invalid /Rect rectangle"
    try:
        values = tuple(float(value) for value in rect_obj)
    except (TypeError, ValueError):
        return None, "Widget has an invalid /Rect rectangle"
    return values, None  # type: ignore[return-value]


def _parse_seed(
    field: dict,
) -> tuple[
    tuple[str, ...],
    tuple[str, ...],
    bool,
    bool,
    SigSeedValueSpec | None,
    str | None,
]:
    sv_obj = _inherited_entry(field, "/SV")
    if sv_obj is None:
        return (), (), False, False, None, None
    if not isinstance(sv_obj, dict):
        return (), (), False, False, None, "Invalid seed value dictionary (/SV)"
    try:
        spec = SigSeedValueSpec.from_pdf_object(sv_obj)
    except Exception as exc:
        return (
            (),
            (),
            False,
            False,
            None,
            f"Invalid seed value dictionary (/SV): {exc}",
        )
    subfilters = tuple(str(sf.value) for sf in spec.subfilters) if spec.subfilters else ()
    digests = tuple(spec.digest_methods) if spec.digest_methods else ()
    return (
        subfilters,
        digests,
        bool(spec.timestamp_required),
        spec.lock_document == SeedLockDocument.LOCK,
        spec,
        None,
    )


def _parse_lock(field: dict) -> tuple[FieldMDPSpec | None, bool, str | None]:
    lock_obj = _inherited_entry(field, "/Lock")
    if lock_obj is None:
        return None, False, None
    if not isinstance(lock_obj, dict):
        return None, True, "Invalid field lock dictionary (/Lock)"
    try:
        spec = FieldMDPSpec.from_pdf_object(lock_obj)
    except Exception as exc:
        return None, True, f"Invalid field lock dictionary (/Lock): {exc}"
    return spec, True, None


def _extract_docmdp_perm(params) -> int | None:
    if not isinstance(params, dict):
        return None
    value = _get_resolved(params, "/P")
    try:
        return int(value) if value is not None else None
    except (TypeError, ValueError):
        return None


def _collect_prior_locks(reader: PdfFileReader) -> tuple[bool, list[FieldMDPSpec]]:
    """Return (docmdp_no_changes, field_mdp_specs) for already signed fields."""
    doc_blocked = False
    field_mdps: list[FieldMDPSpec] = []

    try:
        filled_fields = list(enumerate_sig_fields(reader, filled_status=True))
    except Exception:
        filled_fields = []

    for _name, _value, field_ref in filled_fields:
        field = _resolve_object(field_ref)
        if not isinstance(field, dict):
            continue
        sig_obj = _get_resolved(field, "/V")
        if not isinstance(sig_obj, dict):
            continue
        sig_type = _get_resolved(sig_obj, "/Type")
        if str(sig_type or "") == "/DocTimeStamp":
            continue

        found_docmdp = False
        found_fieldmdp = False
        refs_obj = _get_resolved(sig_obj, "/Reference")
        if isinstance(refs_obj, generic.ArrayObject):
            for raw_ref in refs_obj:
                ref = _resolve_object(raw_ref)
                if not isinstance(ref, dict):
                    continue
                method = str(_get_resolved(ref, "/TransformMethod") or "")
                params = _resolve_object(_get_resolved(ref, "/TransformParams"))
                if method == "/DocMDP":
                    found_docmdp = True
                    perm = _extract_docmdp_perm(params)
                    if perm == MDPPerm.NO_CHANGES.value:
                        doc_blocked = True
                elif method == "/FieldMDP":
                    found_fieldmdp = True
                    if isinstance(params, dict):
                        try:
                            field_mdps.append(FieldMDPSpec.from_pdf_object(params))
                        except Exception as exc:
                            logger.debug(f"Could not read prior FieldMDP spec: {exc}")

        lock_obj = _get_resolved(field, "/Lock")
        if isinstance(lock_obj, dict):
            if not found_docmdp:
                perm = _extract_docmdp_perm(lock_obj)
                if perm == MDPPerm.NO_CHANGES.value:
                    doc_blocked = True
            if not found_fieldmdp:
                try:
                    field_mdps.append(FieldMDPSpec.from_pdf_object(lock_obj))
                except Exception as exc:
                    logger.debug(f"Could not read signed field lock dictionary: {exc}")

    # Catalog /Perms /DocMDP can reference a certification signature whose
    # field entry is missing/malformed; inspect it directly as a fallback.
    perms = _get_resolved(reader.root, "/Perms")
    if isinstance(perms, dict):
        docmdp_obj = _resolve_object(_get_resolved(perms, "/DocMDP"))
        if isinstance(docmdp_obj, dict):
            refs_obj = _get_resolved(docmdp_obj, "/Reference")
            refs = refs_obj if isinstance(refs_obj, generic.ArrayObject) else ()
            for raw_ref in refs:
                ref = _resolve_object(raw_ref)
                if not isinstance(ref, dict):
                    continue
                if str(_get_resolved(ref, "/TransformMethod") or "") != "/DocMDP":
                    continue
                params = _resolve_object(_get_resolved(ref, "/TransformParams"))
                if _extract_docmdp_perm(params) == MDPPerm.NO_CHANGES.value:
                    doc_blocked = True

    return doc_blocked, field_mdps


def _build_field_info(
    reader: PdfFileReader,
    name: str,
    field_ref,
    field_value,
    pages: list[_PageInfo],
    page_dicts: list[dict],
    doc_blocked: bool,
    field_mdps: list[FieldMDPSpec],
) -> SignatureFieldInfo:
    # pyHanko field names can be PDF string subclasses tied to a decrypted
    # document object; expose a plain ``str`` in the public plan/field info.
    plain_name = str(name)
    field = _resolve_object(field_ref)
    if not isinstance(field, dict):
        return SignatureFieldInfo(
            name=plain_name,
            rejection_reason="Field is not signable: /Sig field is not a dictionary",
        )

    reasons: list[str] = []

    # Signed state (/V present, non-null).
    is_signed = False
    if field_value is not None and not isinstance(field_value, generic.NullObject):
        is_signed = True
    else:
        try:
            value_obj = field["/V"]
            is_signed = value_obj is not None and not isinstance(value_obj, generic.NullObject)
        except KeyError:
            is_signed = False

    title = _to_text(_inherited_entry(field, "/TU"))

    flags_value = _inherited_entry(field, "/Ff")
    try:
        flags = int(flags_value) if flags_value is not None else 0
    except (TypeError, ValueError):
        flags = 0
    is_readonly = bool(flags & 1)

    (
        seed_subfilters,
        seed_digests,
        seed_requires_timestamp,
        seed_locked_document,
        seed_spec,
        seed_error,
    ) = _parse_seed(field)
    if seed_error:
        reasons.append(seed_error)

    _lock_spec, lock_after_signing, lock_error = _parse_lock(field)
    if lock_error:
        reasons.append(lock_error)

    is_locked = bool(doc_blocked)
    if not is_locked:
        for spec in field_mdps:
            try:
                if spec.is_locked(plain_name):
                    is_locked = True
                    break
            except Exception as exc:
                logger.debug(f"Could not evaluate field lock for {plain_name}: {exc}")
                continue

    annot: dict | None = None
    widget_ref = field_ref
    structural_error: str | None = None
    try:
        annot = get_single_field_annot(field)
    except FormFillingError as exc:
        structural_error = (
            f"Field is not signable: multiple widgets or invalid widget structure ({exc})"
        )
    except Exception as exc:
        structural_error = f"Field is not signable: invalid widget structure ({exc})"

    if annot is not None:
        # Reject fields whose "single child" is actually a child field.
        if annot is not field and "/T" in annot:
            structural_error = (
                "Field is not signable: field contains child fields instead "
                "of a single widget annotation"
            )
            annot = None
        elif annot is not field:
            subtype = _get_resolved(annot, "/Subtype")
            if subtype is not None and str(subtype) != "/Widget":
                structural_error = "Field is not signable: annotation is not a /Widget"
                annot = None
            else:
                try:
                    kids_raw = field.raw_get("/Kids")
                except KeyError:
                    kids_raw = None
                if isinstance(kids_raw, generic.ArrayObject) and len(kids_raw) == 1:
                    widget_ref = kids_raw[0]
        else:
            subtype = _get_resolved(annot, "/Subtype")
            if subtype is not None and str(subtype) != "/Widget":
                structural_error = "Field is not signable: annotation is not a /Widget"
                annot = None

    rect: tuple[float, float, float, float] | None = None
    page_index: int | None = None
    if annot is not None and structural_error is None:
        rect, rect_error = _parse_rect(annot)
        if rect_error:
            structural_error = f"Field is not signable: {rect_error}"
        else:
            page_index = _find_page_index_with_dicts(pages, page_dicts, annot, field, widget_ref)
            if page_index is None:
                structural_error = (
                    "Field is not signable: widget is not attached to a document page"
                )
    elif structural_error is not None:
        # Attribute multi-widget failure to the field; leave rect/page empty.
        page_index = None

    if structural_error:
        reasons.insert(0, structural_error)
    if is_signed:
        reasons.append("Field is already signed")
    if is_readonly:
        reasons.append("Field is read-only")
    if is_locked:
        reasons.append("Field is locked by a previous signature")

    info = SignatureFieldInfo(
        name=plain_name,
        title=title,
        page_index=page_index,
        rect=rect,
        is_signed=is_signed,
        is_readonly=is_readonly,
        is_locked=is_locked,
        lock_after_signing=lock_after_signing,
        seed_subfilters=seed_subfilters,
        seed_digests=seed_digests,
        seed_requires_timestamp=seed_requires_timestamp,
        seed_locked_document=seed_locked_document,
        rejection_reason="; ".join(reasons) if reasons else None,
    )
    object.__setattr__(info, "_has_seed", seed_spec is not None or seed_error is not None)
    return info


def field_has_seed_constraints(info: SignatureFieldInfo) -> bool:
    """Return True when a signature field carries seed value constraints.

    Such fields require explicit constraint resolution (subfilter, digest,
    timestamp, lock) and are never auto-selected by a signing plan; signing
    them directly still goes through the seed validation in the pipeline.
    """
    if (
        getattr(info, "has_seed", False)
        or info.seed_subfilters
        or info.seed_digests
        or info.seed_requires_timestamp
        or info.seed_locked_document
    ):
        return True
    reason = (info.rejection_reason or "").lower()
    return "seed value" in reason


def list_signature_fields(
    pdf_path: Path,
    password: str | None = None,
) -> list[SignatureFieldInfo]:
    """List all AcroForm signature fields in a PDF.

    Args:
        pdf_path: Path to the PDF file.
        password: Optional user or owner password for encrypted PDFs.

    Returns:
        A list of :class:`SignatureFieldInfo` objects in document form order.
        Each entry carries ``rejection_reason`` when the field cannot be
        signed (already filled, read-only, locked, malformed or not a
        signable single-widget field).
    """
    path = Path(pdf_path)
    fields: list[SignatureFieldInfo] = []
    with path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        authenticate_reader(reader, password)
        if reader.root is None:
            raise PdfReadError("PDF has no document catalog")
        pages, page_dicts = _page_dicts(reader)
        doc_blocked, field_mdps = _collect_prior_locks(reader)
        try:
            enumerated = list(enumerate_sig_fields(reader))
        except FormFillingError as exc:
            raise PdfReadError(str(exc)) from exc
        for name, value, field_ref in enumerated:
            fields.append(
                _build_field_info(
                    reader,
                    name,
                    field_ref,
                    value,
                    pages,
                    page_dicts,
                    doc_blocked,
                    field_mdps,
                )
            )
    return fields


def inspect_signature_field(reader: PdfFileReader, field_name: str) -> SignatureFieldInfo | None:
    """Inspect a single signature field on an authenticated reader."""
    pages, page_dicts = _page_dicts(reader)
    doc_blocked, field_mdps = _collect_prior_locks(reader)
    try:
        for name, value, field_ref in enumerate_sig_fields(reader, with_name=field_name):
            if name != field_name:
                continue
            return _build_field_info(
                reader,
                name,
                field_ref,
                value,
                pages,
                page_dicts,
                doc_blocked,
                field_mdps,
            )
    except FormFillingError:
        return None
    return None


def load_signature_field_seed_spec(
    reader: PdfFileReader, field_name: str
) -> SigSeedValueSpec | None:
    """Return the parsed /SV seed value dictionary for a field, if any."""
    try:
        for name, _value, field_ref in enumerate_sig_fields(reader, with_name=field_name):
            if name != field_name:
                continue
            field = _resolve_object(field_ref)
            if not isinstance(field, dict):
                return None
            sv_obj = _inherited_entry(field, "/SV")
            if sv_obj is None:
                return None
            if not isinstance(sv_obj, dict):
                raise SigningError(f"Invalid seed value dictionary for field '{field_name}'")
            return SigSeedValueSpec.from_pdf_object(sv_obj)
    except FormFillingError:
        return None
    return None


def get_page_rotation(reader: PdfFileReader, page_index: int) -> int:
    """Return the effective ``/Rotate`` value for a 0-based page index."""
    pages, _page_dicts_unused = _page_dicts(reader)
    if not pages:
        return 0
    index = page_index
    if index < 0:
        index += len(pages)
    if 0 <= index < len(pages):
        return pages[index].rotation
    return 0


def get_signature_field_page_rotation(reader: PdfFileReader, field_name: str) -> int:
    """Return the effective page /Rotate value for a signature field's widget."""
    pages, page_dicts = _page_dicts(reader)
    try:
        for name, _value, field_ref in enumerate_sig_fields(reader, with_name=field_name):
            if name != field_name:
                continue
            field = _resolve_object(field_ref)
            if not isinstance(field, dict):
                return 0
            annot = None
            widget_ref = field_ref
            try:
                annot = get_single_field_annot(field)
            except FormFillingError:
                return 0
            if annot is not field:
                try:
                    kids_raw = field.raw_get("/Kids")
                except KeyError:
                    kids_raw = None
                if isinstance(kids_raw, generic.ArrayObject) and len(kids_raw) == 1:
                    widget_ref = kids_raw[0]
            page_index = _find_page_index_with_dicts(pages, page_dicts, annot, field, widget_ref)
            if page_index is not None and 0 <= page_index < len(pages):
                return pages[page_index].rotation
            return 0
    except FormFillingError:
        return 0
    return 0


def _collect_all_field_names(reader: PdfFileReader) -> set[str]:
    names: set[str] = set()
    try:
        fields = reader.root["/AcroForm"]["/Fields"]
    except (KeyError, TypeError, AttributeError):
        return names
    if not isinstance(fields, generic.ArrayObject):
        return names

    def walk(field_list, parent_name: str, seen: set[int]) -> None:
        if not isinstance(field_list, generic.ArrayObject):
            return
        for field_ref in field_list:
            ref_key = None
            if isinstance(field_ref, generic.IndirectObject):
                ref_key = (field_ref.idnum, field_ref.generation)
                if ref_key in seen:
                    continue
                seen = seen | {ref_key}
            field = _resolve_object(field_ref)
            if not isinstance(field, dict):
                continue
            name_value = _get_resolved(field, "/T")
            if name_value is None:
                # Bare widget annotation; not a named field.
                continue
            field_name = _to_text(name_value)
            if not field_name:
                continue
            fq_name = f"{parent_name}.{field_name}" if parent_name else field_name
            names.add(fq_name)
            if "/Kids" in field:
                try:
                    kids_raw = field.raw_get("/Kids")
                except KeyError:
                    continue
                kids = _resolve_object(kids_raw)
                if isinstance(kids, generic.ArrayObject):
                    walk(kids, fq_name, seen)

    walk(fields, "", set())
    return names


def next_free_signature_field_name(reader: PdfFileReader, base: str = "Signature") -> str:
    """Return a free signature field name considering signed and empty fields.

    The lowest positive numeric suffix not used by any existing form field is
    returned (``base + "1"``, ``base + "2"``, ...).
    """
    used = _collect_all_field_names(reader)
    suffix = 1
    while f"{base}{suffix}" in used:
        suffix += 1
    return f"{base}{suffix}"


def find_signature_field_references(handler, field_name: str) -> list:
    """Return writer/reader indirect references for a field and its widgets.

    Used to mark separate widget annotations for update before pyHanko
    replaces their appearance stream.
    """
    refs: list = []
    try:
        candidates = enumerate_sig_fields(handler, with_name=field_name)
        for name, _value, field_ref in candidates:
            if name != field_name:
                continue
            refs.append(field_ref)
            field = _resolve_object(field_ref)
            if not isinstance(field, dict):
                break
            if "/Kids" in field:
                try:
                    kids_raw = field.raw_get("/Kids")
                except KeyError:
                    kids_raw = None
                kids = _resolve_object(kids_raw) if kids_raw is not None else None
                if isinstance(kids, generic.ArrayObject):
                    for kid in kids:
                        if isinstance(kid, generic.IndirectObject):
                            refs.append(kid)
            break
    except Exception as exc:
        logger.warning(f"Could not collect signature field references for {field_name!r}: {exc}")
    if not refs:
        logger.warning(
            f"No signature field references resolved for {field_name!r}; "
            "separate widget appearance updates may not be persisted"
        )
    return refs
