"""Unit tests for per-file signing plan resolution."""

from __future__ import annotations

import os
import sys
from dataclasses import FrozenInstanceError, asdict, fields, replace
from pathlib import Path

import fitz
import pytest
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import (
    ArrayObject,
    ByteStringObject,
    DictionaryObject,
    NumberObject,
    pdf_name,
    pdf_string,
)
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign.fields import (
    SeedLockDocument,
    SigSeedSubFilter,
    SigSeedValFlags,
    SigSeedValueSpec,
)

from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.signer.signing_plan import (
    Placement,
    SigningDefaults,
    SigningPlan,
    SigningPlanEntry,
    SigningPlanOverride,
    build_signing_plan,
    file_fingerprint,
    path_lookup_key,
    redact_secret,
    revalidate_plan_entry,
    verify_plan_entry_before_signing,
)

USER_PASSWORD = "user-secret"  # noqa: S105
OWNER_PASSWORD = "owner-secret"  # noqa: S105
WRONG_PASSWORD = "wrong-password"  # noqa: S105

DEFAULT_RECT = (100.0, 100.0, 300.0, 150.0)


def _make_page(writer: PdfFileWriter, *, rotation: int = 0):
    page = DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): ArrayObject([NumberObject(v) for v in (0, 0, 612, 792)]),
            pdf_name("/Resources"): DictionaryObject(),
            pdf_name("/Annots"): ArrayObject(),
        }
    )
    if rotation:
        page[pdf_name("/Rotate")] = NumberObject(rotation)
    ref = writer.insert_page(page)
    return ref, page


def _field_dict(
    page_ref,
    name: str,
    *,
    rect: tuple[float, float, float, float] = DEFAULT_RECT,
    readonly: bool = False,
    signed: bool = False,
    seed=None,
    lock=None,
) -> DictionaryObject:
    field = DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Annot"),
            pdf_name("/Subtype"): pdf_name("/Widget"),
            pdf_name("/FT"): pdf_name("/Sig"),
            pdf_name("/T"): pdf_string(name),
            pdf_name("/Rect"): ArrayObject([NumberObject(value) for value in rect]),
            pdf_name("/P"): page_ref,
            pdf_name("/Ff"): NumberObject(1 if readonly else 0),
            pdf_name("/F"): NumberObject(4),
        }
    )
    if seed is not None:
        seed_obj = seed.as_pdf_object() if hasattr(seed, "as_pdf_object") else seed
        field[pdf_name("/SV")] = seed_obj
    if lock is not None:
        lock_obj = lock.as_sig_field_lock() if hasattr(lock, "as_sig_field_lock") else lock
        field[pdf_name("/Lock")] = lock_obj
    if signed:
        field[pdf_name("/V")] = DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Sig"),
                pdf_name("/ByteRange"): ArrayObject([NumberObject(0) for _ in range(4)]),
                pdf_name("/Contents"): ByteStringObject(b"\x00"),
            }
        )
    return field


def _make_form_pdf(
    path: Path,
    field_specs: list[dict],
    *,
    rotation: int = 0,
    encrypt: tuple[str, str, StandardPermissions] | None = None,
) -> Path:
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer, rotation=rotation)
    field_refs = []
    for spec in field_specs:
        field = _field_dict(
            page_ref,
            spec.pop("name"),
            rect=spec.pop("rect", DEFAULT_RECT),
            readonly=spec.pop("readonly", False),
            signed=spec.pop("signed", False),
            seed=spec.pop("seed", None),
            lock=spec.pop("lock", None),
        )
        if "/SV" in field:
            field[pdf_name("/SV")] = writer.add_object(field[pdf_name("/SV")])
        if "/Lock" in field:
            field[pdf_name("/Lock")] = writer.add_object(field[pdf_name("/Lock")])
        field_ref = writer.add_object(field)
        page[pdf_name("/Annots")].append(field_ref)
        field_refs.append(field_ref)
    writer.root[pdf_name("/AcroForm")] = DictionaryObject(
        {pdf_name("/Fields"): ArrayObject(field_refs)}
    )
    if encrypt is not None:
        owner, user, permissions = encrypt
        writer.encrypt(owner, user, perms=permissions)
    with path.open("wb") as output:
        writer.write(output)
    return path


def _make_locked_pdf(path: Path) -> Path:
    """Certification signature (DocMDP P=1) that locks the empty field."""
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer)
    cert_sig = DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Sig"),
            pdf_name("/ByteRange"): ArrayObject([NumberObject(0) for _ in range(4)]),
            pdf_name("/Contents"): ByteStringObject(b"\x00"),
            pdf_name("/Reference"): ArrayObject(
                [
                    DictionaryObject(
                        {
                            pdf_name("/Type"): pdf_name("/SigRef"),
                            pdf_name("/TransformMethod"): pdf_name("/DocMDP"),
                            pdf_name("/TransformParams"): DictionaryObject(
                                {
                                    pdf_name("/Type"): pdf_name("/TransformParams"),
                                    pdf_name("/V"): pdf_name("/1.2"),
                                    pdf_name("/P"): NumberObject(1),
                                }
                            ),
                        }
                    )
                ]
            ),
        }
    )
    cert_field = _field_dict(page_ref, "Certified", signed=True)
    cert_field[pdf_name("/V")] = writer.add_object(cert_sig)
    empty_field = _field_dict(page_ref, "Locked")
    refs = []
    for field in (cert_field, empty_field):
        ref = writer.add_object(field)
        page[pdf_name("/Annots")].append(ref)
        refs.append(ref)
    writer.root[pdf_name("/AcroForm")] = DictionaryObject({pdf_name("/Fields"): ArrayObject(refs)})
    with path.open("wb") as output:
        writer.write(output)
    return path


def _make_text_pdf(
    path: Path,
    *,
    labels: list[tuple[int, tuple[float, float], str]] | None = None,
    pages: int = 1,
    with_image_only: bool = False,
) -> Path:
    import io

    from PIL import Image

    doc = fitz.open()
    for _ in range(pages):
        doc.new_page(width=612, height=792)
    if with_image_only:
        buffer = io.BytesIO()
        Image.new("RGB", (20, 20), (120, 120, 120)).save(buffer, format="PNG")
        doc[0].insert_image(fitz.Rect(100, 100, 300, 250), stream=buffer.getvalue())
    for page_index, point, text in labels or []:
        doc[page_index].insert_text(point, text, fontsize=12)
    doc.save(str(path))
    doc.close()
    return path


def _defaults(**overrides) -> SigningDefaults:
    values = {
        "appearance": SignatureAppearance(visible=True, page="last"),
    }
    values.update(overrides)
    return SigningDefaults(**values)


# --- Contract / value objects -------------------------------------------------


def test_plan_contract_has_exact_frozen_fields() -> None:
    assert [item.name for item in fields(Placement)] == ["page_index", "rect", "source"]
    assert [item.name for item in fields(SigningPlanEntry)] == [
        "input_path",
        "fingerprint",
        "target",
        "field_name",
        "placement",
        "appearance",
        "status",
        "blockers",
        "warnings",
        "output_hint",
    ]
    assert [item.name for item in fields(SigningPlan)] == ["defaults", "entries"]

    placement = Placement(0, (10, 20, 110, 70), "manual")
    with pytest.raises(FrozenInstanceError):
        placement.page_index = 1  # type: ignore[misc]
    defaults = SigningDefaults()
    entry = SigningPlanEntry(
        input_path=Path("a.pdf"),
        fingerprint=(1, 2),
        target="new",
        field_name=None,
        placement=placement,
        appearance=None,
        status="ready",
        blockers=(),
        warnings=(),
        output_hint=None,
    )
    with pytest.raises(FrozenInstanceError):
        entry.status = "blocked"  # type: ignore[misc]
    plan = SigningPlan(defaults=defaults, entries=(entry,))
    with pytest.raises(FrozenInstanceError):
        plan.defaults = defaults  # type: ignore[misc]


def test_placement_validates_and_normalizes_geometry() -> None:
    assert Placement(1, (200, 300, 100, 150), "label").rect == (100.0, 150.0, 200.0, 300.0)
    for args in [
        (-1, (0, 0, 10, 10), "manual"),
        (True, (0, 0, 10, 10), "manual"),
        (0, (0, 0, 0, 10), "manual"),
        (0, (0, 0, 10, 10), "other"),
        (0, (0, 0, float("nan"), 10), "manual"),
        (0, (0, 0, 10), "manual"),
    ]:
        with pytest.raises(ValueError):
            Placement(*args)  # type: ignore[arg-type]


def test_signing_defaults_freezes_output_paths_and_archive_urls() -> None:
    defaults = SigningDefaults(
        output_dir="out",
        archive_ts_tsa_urls=["https://tsa.example"],
    )
    assert defaults.output_dir == Path("out")
    assert defaults.archive_ts_tsa_urls == ("https://tsa.example",)
    with pytest.raises(TypeError):
        SigningDefaults(cert_id="not-bytes")  # type: ignore[arg-type]


# --- Fingerprint / output hints ----------------------------------------------


def test_file_fingerprint_is_size_and_mtime_ns(tmp_path: Path) -> None:
    pdf = _make_text_pdf(tmp_path / "fp.pdf", labels=[(0, (72, 72), "Doc")])
    stat = pdf.stat()
    assert file_fingerprint(pdf) == (stat.st_size, stat.st_mtime_ns)
    assert file_fingerprint(tmp_path / "missing.pdf") == (0, 0)


def test_output_hint_avoids_collisions_and_does_not_create_output_dir(tmp_path: Path) -> None:
    pdf = _make_text_pdf(tmp_path / "doc.pdf", labels=[(0, (72, 72), "Doc")])
    existing = tmp_path / "doc_signed.pdf"
    existing.write_bytes(b"old")

    plan = build_signing_plan([pdf], {}, _defaults(appearance=SignatureAppearance(visible=False)))

    assert plan.entries[0].output_hint == tmp_path / "doc_signed (2).pdf"

    missing_dir = tmp_path / "future-out"
    other_dir = tmp_path / "other"
    other_dir.mkdir()
    duplicate = _make_text_pdf(other_dir / "doc.pdf", labels=[(0, (72, 72), "Doc")])
    plan_2 = build_signing_plan(
        [pdf, duplicate],
        {},
        SigningDefaults(
            appearance=SignatureAppearance(visible=False),
            output_dir=missing_dir,
        ),
    )
    hints = [entry.output_hint for entry in plan_2.entries]
    assert hints == [
        missing_dir / "doc_signed.pdf",
        missing_dir / "doc_signed (2).pdf",
    ]
    assert not missing_dir.exists()


def test_output_hint_respects_overwrite(tmp_path: Path) -> None:
    pdf = _make_text_pdf(tmp_path / "doc.pdf", labels=[(0, (72, 72), "Doc")])
    (tmp_path / "doc_signed.pdf").write_bytes(b"old")

    plan = build_signing_plan(
        [pdf],
        {},
        SigningDefaults(appearance=SignatureAppearance(visible=False), overwrite=True),
    )

    assert plan.entries[0].output_hint == tmp_path / "doc_signed.pdf"


# --- Existing fields / blockers ----------------------------------------------


def test_single_usable_field_is_auto_selected(tmp_path: Path) -> None:
    pdf = _make_form_pdf(tmp_path / "single.pdf", [{"name": "Sig1"}])
    defaults = _defaults()

    plan = build_signing_plan([pdf], {}, defaults)

    entry = plan.entries[0]
    assert plan.defaults is defaults
    assert entry.input_path == pdf
    assert entry.fingerprint == file_fingerprint(pdf)
    assert entry.target == "field"
    assert entry.field_name == "Sig1"
    assert entry.status == "ready"
    assert entry.placement == Placement(0, DEFAULT_RECT, "field")
    assert entry.appearance is defaults.appearance
    assert entry.blockers == ()
    assert entry.warnings == ()
    assert entry.output_hint == tmp_path / "single_signed.pdf"


def test_multiple_usable_fields_need_choice(tmp_path: Path) -> None:
    pdf = _make_form_pdf(
        tmp_path / "multi.pdf",
        [{"name": "First"}, {"name": "Second", "rect": (50, 50, 150, 100)}],
    )

    plan = build_signing_plan([pdf], {}, _defaults())

    entry = plan.entries[0]
    assert entry.status == "needs_choice"
    assert entry.target == "field"
    assert entry.field_name is None
    assert entry.placement is None
    assert any("First" in blocker and "Second" in blocker for blocker in entry.blockers)
    assert entry.output_hint == tmp_path / "multi_signed.pdf"


def test_existing_signed_or_readonly_field_blocks_instead_of_creating_new(tmp_path: Path) -> None:
    pdf = _make_form_pdf(
        tmp_path / "rejected.pdf",
        [
            {"name": "Signed", "signed": True},
            {"name": "ReadOnly", "readonly": True},
        ],
    )

    entry = build_signing_plan([pdf], {}, _defaults()).entries[0]

    assert entry.target == "blocked"
    assert entry.status == "blocked"
    assert entry.placement is None
    assert entry.field_name is None
    assert entry.output_hint is None
    joined = " ".join(entry.blockers).lower()
    assert "signed" in joined
    assert "read-only" in joined


def test_locked_document_field_blocks(tmp_path: Path) -> None:
    pdf = _make_locked_pdf(tmp_path / "locked.pdf")

    entry = build_signing_plan([pdf], {}, _defaults()).entries[0]

    assert entry.target == "blocked"
    assert entry.status == "blocked"
    joined = " ".join(entry.blockers).lower()
    assert "locked" in joined


def test_seeded_field_is_blocked_with_seed_reason(tmp_path: Path) -> None:
    seed = SigSeedValueSpec(
        flags=SigSeedValFlags.SUBFILTER | SigSeedValFlags.DIGEST_METHOD,
        subfilters=[SigSeedSubFilter.PADES],
        digest_methods=["sha512", "sha256"],
        timestamp_required=True,
        lock_document=SeedLockDocument.LOCK,
    )
    pdf = _make_form_pdf(tmp_path / "seeded.pdf", [{"name": "Seeded", "seed": seed}])

    entry = build_signing_plan([pdf], {}, _defaults()).entries[0]

    assert entry.target == "blocked"
    assert entry.status == "blocked"
    assert entry.placement is None
    assert any("seed" in blocker.lower() for blocker in entry.blockers)


def test_any_seed_value_dictionary_blocks_without_auto_fallback(tmp_path: Path) -> None:
    pdf = _make_form_pdf(
        tmp_path / "empty_seed.pdf", [{"name": "Seeded", "seed": SigSeedValueSpec()}]
    )

    entry = build_signing_plan([pdf], {}, _defaults()).entries[0]

    assert entry.target == "blocked"
    assert entry.status == "blocked"
    assert any("seed" in blocker.lower() for blocker in entry.blockers)


def test_missing_and_corrupt_files_are_blocked(tmp_path: Path) -> None:
    corrupt = tmp_path / "corrupt.pdf"
    corrupt.write_bytes(b"not a pdf at all")
    missing = tmp_path / "missing.pdf"

    plan = build_signing_plan(
        [missing, corrupt],
        {},
        _defaults(appearance=SignatureAppearance(visible=False)),
    )

    missing_entry, corrupt_entry = plan.entries
    assert missing_entry.target == "blocked"
    assert missing_entry.status == "blocked"
    assert missing_entry.fingerprint == (0, 0)
    assert any("not found" in blocker.lower() for blocker in missing_entry.blockers)
    assert missing_entry.output_hint is None

    assert corrupt_entry.target == "blocked"
    assert corrupt_entry.status == "blocked"
    assert corrupt_entry.fingerprint == file_fingerprint(corrupt)
    assert any(
        "unreadable" in blocker.lower() or "corrupt" in blocker.lower()
        for blocker in corrupt_entry.blockers
    )


def test_encrypted_pdf_password_requirements_and_permissions(tmp_path: Path) -> None:
    restricted = StandardPermissions.ALLOW_PRINTING
    restricted_pdf = _make_form_pdf(
        tmp_path / "restricted.pdf",
        [{"name": "Sig1"}],
        encrypt=(OWNER_PASSWORD, USER_PASSWORD, restricted),
    )
    allowed = StandardPermissions.allow_everything()
    allowed_pdf = _make_form_pdf(
        tmp_path / "allowed.pdf",
        [{"name": "Sig1"}],
        encrypt=(OWNER_PASSWORD, USER_PASSWORD, allowed),
    )

    missing_pw = build_signing_plan([allowed_pdf], {}, _defaults()).entries[0]
    assert missing_pw.status == "blocked"
    assert any("password" in blocker.lower() for blocker in missing_pw.blockers)

    wrong_pw = build_signing_plan(
        [allowed_pdf], {allowed_pdf: WRONG_PASSWORD}, _defaults()
    ).entries[0]
    assert wrong_pw.status == "blocked"
    assert any("incorrect" in blocker.lower() for blocker in wrong_pw.blockers)

    blocked_permissions = build_signing_plan(
        [restricted_pdf], {restricted_pdf: USER_PASSWORD}, _defaults()
    ).entries[0]
    assert blocked_permissions.target == "blocked"
    assert blocked_permissions.status == "blocked"
    joined = " ".join(blocked_permissions.blockers).lower()
    assert "permission" in joined
    assert "owner password" in joined

    owner_ok = build_signing_plan(
        [restricted_pdf], {restricted_pdf: OWNER_PASSWORD}, _defaults()
    ).entries[0]
    assert owner_ok.status == "ready"
    assert owner_ok.target == "field"
    assert owner_ok.field_name == "Sig1"

    user_ok = build_signing_plan([allowed_pdf], {allowed_pdf: USER_PASSWORD}, _defaults()).entries[
        0
    ]
    assert user_ok.status == "ready"
    assert user_ok.target == "field"


def test_encrypted_new_field_permission_block_and_owner_ready(tmp_path: Path) -> None:
    fmt = fitz.open()
    page = fmt.new_page(width=612, height=792)
    page.insert_text((72, 72), "No form fields")
    restricted_pdf = tmp_path / "restricted_no_fields.pdf"
    fmt.save(
        str(restricted_pdf),
        encryption=fitz.PDF_ENCRYPT_AES_256,
        owner_pw=OWNER_PASSWORD,
        user_pw=USER_PASSWORD,
        permissions=int(fitz.PDF_PERM_PRINT | fitz.PDF_PERM_COPY),
    )
    fmt.close()

    blocked = build_signing_plan(
        [restricted_pdf],
        {restricted_pdf: USER_PASSWORD},
        _defaults(appearance=SignatureAppearance(visible=False)),
    ).entries[0]
    assert blocked.target == "blocked"
    assert blocked.status == "blocked"
    assert any("permission" in reason.lower() for reason in blocked.blockers)

    owner = build_signing_plan(
        [restricted_pdf],
        {restricted_pdf: OWNER_PASSWORD},
        _defaults(appearance=SignatureAppearance(visible=False)),
    ).entries[0]
    assert owner.status == "ready"
    assert owner.target == "new"
    assert owner.placement is None


# --- New fields / placement ---------------------------------------------------


def test_no_fields_visible_uses_label_anchor(tmp_path: Path) -> None:
    pdf = _make_text_pdf(tmp_path / "label.pdf", labels=[(0, (72, 200), "Firma:")])

    entry = build_signing_plan([pdf], {}, _defaults()).entries[0]

    assert entry.target == "new"
    assert entry.status == "ready"
    assert entry.field_name is None
    assert entry.placement is not None
    assert entry.placement.source == "label"
    assert entry.placement.page_index == 0
    assert entry.appearance is not None and entry.appearance.visible is True
    assert entry.warnings == ()


def test_no_fields_no_label_falls_back_to_free_space_with_warning(tmp_path: Path) -> None:
    pdf = _make_text_pdf(tmp_path / "plain.pdf", labels=[(0, (72, 72), "Just a document")])

    entry = build_signing_plan([pdf], {}, _defaults()).entries[0]

    assert entry.target == "new"
    assert entry.status == "ready"
    assert entry.placement is not None
    assert entry.placement.source == "free_space"
    assert any("label" in warning.lower() for warning in entry.warnings)


def test_image_only_pdf_falls_back_with_low_confidence_warning(tmp_path: Path) -> None:
    pdf = _make_text_pdf(tmp_path / "image.pdf", with_image_only=True)

    entry = build_signing_plan([pdf], {}, _defaults()).entries[0]

    assert entry.target == "new"
    assert entry.status == "ready"
    assert entry.placement is not None
    assert entry.placement.source == "free_space"
    joined = " ".join(entry.warnings).lower()
    assert "low confidence" in joined
    assert "text layer" in joined


def test_invisible_default_creates_new_field_without_placement(tmp_path: Path) -> None:
    pdf = _make_text_pdf(tmp_path / "invisible.pdf", labels=[(0, (72, 200), "Firma:")])

    entry = build_signing_plan(
        [pdf],
        {},
        SigningDefaults(appearance=SignatureAppearance(visible=False)),
    ).entries[0]

    assert entry.target == "new"
    assert entry.status == "ready"
    assert entry.placement is None
    assert entry.appearance is not None
    assert entry.appearance.visible is False


def test_multipage_default_last_searches_last_page(tmp_path: Path) -> None:
    pdf = _make_text_pdf(
        tmp_path / "pages.pdf",
        labels=[(0, (72, 200), "Firma:"), (1, (72, 200), "Signature:")],
        pages=2,
    )

    entry = build_signing_plan([pdf], {}, _defaults()).entries[0]

    assert entry.placement is not None
    assert entry.placement.page_index == 1
    assert entry.placement.source == "label"


# --- Overrides -----------------------------------------------------------------


def test_overrides_pin_field_new_manual_placement_and_skip(tmp_path: Path) -> None:
    multi = _make_form_pdf(
        tmp_path / "multi.pdf",
        [{"name": "First"}, {"name": "Second", "rect": (50, 50, 150, 100)}],
    )
    plain = _make_text_pdf(tmp_path / "plain.pdf", labels=[(0, (72, 200), "Firma:")])
    rejected = _make_form_pdf(tmp_path / "rejected.pdf", [{"name": "Signed", "signed": True}])

    pinned = build_signing_plan(
        [multi],
        {},
        _defaults(),
        overrides={str(multi): SigningPlanOverride(field_name="Second")},
    ).entries[0]
    assert pinned.status == "ready"
    assert pinned.field_name == "Second"
    assert pinned.placement == Placement(0, (50, 50, 150, 100), "field")

    skip = build_signing_plan([plain], {}, _defaults(), overrides={plain: {"skip": True}}).entries[
        0
    ]
    assert skip.status == "skipped"
    assert skip.target == "new"
    assert skip.field_name is None

    manual = Placement(0, (20, 30, 120, 80), "manual")
    forced_new = build_signing_plan(
        [multi],
        {},
        _defaults(),
        overrides={multi: {"target": "new", "placement": manual}},
    ).entries[0]
    assert forced_new.status == "ready"
    assert forced_new.target == "new"
    assert forced_new.field_name is None
    assert forced_new.placement == manual

    allowed_new = build_signing_plan(
        [rejected],
        {},
        _defaults(),
        overrides={rejected: SigningPlanOverride(target="new")},
    ).entries[0]
    assert allowed_new.status == "ready"
    assert allowed_new.target == "new"
    assert allowed_new.placement is not None
    assert allowed_new.placement.source in ("label", "free_space")

    appearance = SignatureAppearance(visible=False)
    invisible_new = build_signing_plan(
        [multi],
        {},
        _defaults(),
        overrides={multi: SigningPlanOverride(target="new", appearance=appearance)},
    ).entries[0]
    assert invisible_new.placement is None
    assert invisible_new.appearance is appearance


def test_override_edge_cases_block_without_silent_fallback(tmp_path: Path) -> None:
    plain = _make_text_pdf(tmp_path / "plain.pdf", labels=[(0, (72, 200), "Firma:")])
    form = _make_form_pdf(tmp_path / "form.pdf", [{"name": "Sig1"}])
    missing = tmp_path / "missing.pdf"

    missing_field = build_signing_plan(
        [form], {}, _defaults(), overrides={form: SigningPlanOverride(field_name="Nope")}
    ).entries[0]
    assert missing_field.status == "blocked"
    assert missing_field.target == "blocked"
    assert any("not found" in blocker.lower() for blocker in missing_field.blockers)

    field_without_fields = build_signing_plan(
        [plain], {}, _defaults(), overrides={plain: SigningPlanOverride(target="field")}
    ).entries[0]
    assert field_without_fields.status == "blocked"
    assert field_without_fields.target == "blocked"
    assert field_without_fields.placement is None

    skipped_missing = build_signing_plan(
        [missing], {}, _defaults(), overrides={missing: SigningPlanOverride(target="skip")}
    ).entries[0]
    assert skipped_missing.status == "skipped"
    assert skipped_missing.target == "blocked"

    invalid_page = Placement(5, (10, 10, 100, 60), "manual")
    bad_placement = build_signing_plan(
        [plain],
        {},
        _defaults(),
        overrides={plain: SigningPlanOverride(target="new", placement=invalid_page)},
    ).entries[0]
    assert bad_placement.status == "blocked"
    assert any("out of range" in blocker.lower() for blocker in bad_placement.blockers)

    invisible_manual = build_signing_plan(
        [plain],
        {},
        SigningDefaults(appearance=SignatureAppearance(visible=False)),
        overrides={plain: {"placement": invalid_page}},
    ).entries[0]
    # Invisible appearance ignores manual placement with a warning rather than
    # creating a visible field.
    assert invisible_manual.placement is None
    assert any("placement" in warning.lower() for warning in invisible_manual.warnings)


def test_override_for_unreadable_invalid_page_does_not_silently_invent_target(
    tmp_path: Path,
) -> None:
    plain = _make_text_pdf(tmp_path / "plain.pdf", labels=[(0, (72, 200), "Firma:")])
    entry = build_signing_plan(
        [plain],
        {},
        _defaults(),
        overrides={plain: SigningPlanOverride(target="field")},
    ).entries[0]
    assert entry.status == "blocked"
    assert any("field" in blocker.lower() for blocker in entry.blockers)


# --- Secrets / revalidation ----------------------------------------------------


def test_passwords_are_never_stored_in_plan_or_repr(tmp_path: Path) -> None:
    pdf = _make_form_pdf(
        tmp_path / "secret.pdf",
        [{"name": "Sig1"}],
        encrypt=(OWNER_PASSWORD, USER_PASSWORD, StandardPermissions.allow_everything()),
    )
    secret = USER_PASSWORD
    plan = build_signing_plan(
        [pdf],
        {pdf: secret},
        _defaults(reason="Approved", location="Office"),
    )
    assert plan.entries[0].status == "ready"
    rendered = repr(plan) + str(plan) + repr(plan.entries[0]) + repr(plan.defaults)
    assert secret not in rendered
    assert OWNER_PASSWORD not in rendered
    serialized = repr(asdict(plan))
    assert secret not in serialized
    for dataclass_type in (Placement, SigningDefaults, SigningPlanEntry, SigningPlan):
        assert all("password" not in item.name.lower() for item in fields(dataclass_type))
    assert secret not in repr(asdict(plan))


def test_verify_plan_entry_detects_stale_file_and_missing_target(tmp_path: Path) -> None:
    form = _make_form_pdf(tmp_path / "form.pdf", [{"name": "Sig1"}])
    plan = build_signing_plan([form], {}, _defaults())
    entry = plan.entries[0]
    assert verify_plan_entry_before_signing(entry) is None

    form.write_bytes(form.read_bytes() + b"\n% changed")
    stale = verify_plan_entry_before_signing(entry)
    assert stale is not None
    assert "changed" in stale.lower()

    fresh = build_signing_plan([form], {}, _defaults()).entries[0]
    assert verify_plan_entry_before_signing(fresh) is None
    missing_target = replace(fresh, field_name="NoSuchField")
    reason = verify_plan_entry_before_signing(missing_target)
    assert reason is not None
    assert "no longer available" in reason.lower()

    # Fingerprint mismatch must win even when the target also changed.
    form.write_bytes(form.read_bytes() + b"\n% again")
    assert verify_plan_entry_before_signing(missing_target) is not None
    assert "changed" in (verify_plan_entry_before_signing(missing_target) or "").lower()


def test_skip_override_keeps_ready_entry_metadata(tmp_path: Path) -> None:
    form = _make_form_pdf(tmp_path / "form.pdf", [{"name": "Sig1"}])
    entry = build_signing_plan(
        [form], {}, _defaults(), overrides={form: SigningPlanOverride(skip=True)}
    ).entries[0]
    assert entry.status == "skipped"
    assert entry.target == "field"
    assert entry.field_name == "Sig1"
    assert entry.placement is not None
    assert entry.output_hint == tmp_path / "form_signed.pdf"
    assert entry.blockers == ()


def test_sign_plan_forwards_per_entry_targets_defaults_and_auth(
    monkeypatch, tmp_path: Path
) -> None:
    from unittest.mock import MagicMock

    from pdfsigner.core.signer.batch_manager import BatchManager
    from pdfsigner.core.signer.pdf_signer import SigningResult

    form = _make_form_pdf(tmp_path / "form.pdf", [{"name": "Sig1"}])
    plain = _make_text_pdf(tmp_path / "plain.pdf", labels=[(0, (72, 200), "Firma:")])
    entry_appearance = SignatureAppearance(visible=True, width_mm=60, height_mm=24)
    defaults = SigningDefaults(
        appearance=SignatureAppearance(visible=False),
        reason="Approved",
        location="Office",
        contact_info="signer@example.test",
        template_override="corporate",
        embed_ltv=True,
        output_dir=tmp_path / "out",
        output_suffix="_custom",
        overwrite=False,
        add_archive_ts=False,
        archive_ts_tsa_urls=("https://tsa.example.test",),
        cert_id=b"cert-id",
    )
    plan = build_signing_plan(
        [form, plain],
        {},
        defaults,
        overrides={plain: SigningPlanOverride(appearance=entry_appearance)},
    )
    secret = "execution-secret"  # noqa: S105
    captured: list[dict] = []

    def fake_sign(input_path, **kwargs):
        captured.append(dict(kwargs))
        return SigningResult(success=True, input_path=input_path, output_path=tmp_path / "out.pdf")

    mock_signer = MagicMock()
    mock_signer.sign_pdf.side_effect = fake_sign
    manager = BatchManager(signer=MagicMock())
    monkeypatch.setattr(manager, "_get_signer", lambda: mock_signer)

    result = manager.sign_plan(
        plan,
        {form: secret, plain: secret},
        None,
        overwrite=False,
    )

    assert result.successful == 2
    assert len(captured) == 2
    first, second = captured
    assert first["field_name"] == "Sig1"
    assert first["placement"] is None
    assert first["appearance"] is defaults.appearance
    assert second["field_name"] is None
    assert second["placement"] == plan.entries[1].placement
    assert second["appearance"] is entry_appearance
    for call in captured:
        assert call["reason"] == "Approved"
        assert call["location"] == "Office"
        assert call["contact_info"] == "signer@example.test"
        assert call["embed_ltv"] is True
        assert call["output_dir"] == tmp_path / "out"
        assert call["output_suffix"] == "_custom"
        assert call["add_archive_ts"] is False
        assert call["archive_ts_tsa_urls"] == ["https://tsa.example.test"]
        assert call["cert_id"] == b"cert-id"
        assert call["password"] == secret
        assert call["overwrite"] is False
        assert isinstance(call["reserved"], set)
    assert first["template_override"] == "corporate"
    assert second["template_override"] == ""
    assert captured[0]["reserved"] is captured[1]["reserved"]
    assert secret not in repr(plan)


@pytest.mark.parametrize(
    "bad_override",
    [
        {"skip": "yes"},
        {"skip": 1},
        {"target": ["skip"]},
        {"target": "bogus"},
        {"target": "skip", "placement": {"page_index": 0, "rect": (10, 10, 100)}},
        {"placement": {"rect": (10, 10, 100, 60)}},
        {
            "placement": {
                "page_index": 0,
                "rect": (10, 10, 100, 60),
                "source": "bogus",
            }
        },
        {"unknown_key": True},
        {"field_name": 123},
        {"appearance": object()},
    ],
)
def test_invalid_overrides_raise_instead_of_auto_resolving(
    tmp_path: Path, bad_override: dict
) -> None:
    plain = _make_text_pdf(tmp_path / "plain.pdf", labels=[(0, (72, 200), "Firma:")])

    with pytest.raises(ValueError):
        build_signing_plan(
            [plain],
            {},
            _defaults(),
            overrides={plain: bad_override},
        )


def test_invalid_override_object_skip_rejected() -> None:
    with pytest.raises(TypeError):
        SigningPlanOverride(skip="yes")  # type: ignore[arg-type]
    with pytest.raises(TypeError):
        SigningPlanOverride(field_name=123)  # type: ignore[arg-type]


def test_target_field_with_placement_is_blocked_not_forced_new(tmp_path: Path) -> None:
    form = _make_form_pdf(tmp_path / "form.pdf", [{"name": "Sig1"}])
    placement = Placement(0, (20, 30, 120, 80), "manual")

    entry = build_signing_plan(
        [form],
        {},
        _defaults(),
        overrides={form: SigningPlanOverride(target="field", placement=placement)},
    ).entries[0]

    assert entry.status == "blocked"
    assert entry.target == "blocked"
    assert entry.field_name is None
    assert entry.placement is None
    assert entry.output_hint is None
    joined = " ".join(entry.blockers).lower()
    assert "placement" in joined
    assert "field" in joined

    pinned_conflict = build_signing_plan(
        [form],
        {},
        _defaults(),
        overrides={
            form: SigningPlanOverride(target="field", field_name="Sig1", placement=placement)
        },
    ).entries[0]
    assert pinned_conflict.status == "blocked"
    assert pinned_conflict.target == "blocked"


def test_distinct_case_paths_keep_distinct_passwords_and_overrides(
    tmp_path: Path, monkeypatch
) -> None:
    if not sys.platform.startswith("linux"):
        pytest.skip("requires a case-sensitive POSIX filesystem")
    upper = _make_form_pdf(
        tmp_path / "A.pdf",
        [{"name": "Upper"}],
        encrypt=(OWNER_PASSWORD, "pw-upper", StandardPermissions.allow_everything()),
    )
    lower = _make_form_pdf(
        tmp_path / "a.pdf",
        [{"name": "Lower"}],
        encrypt=(OWNER_PASSWORD, "pw-lower", StandardPermissions.allow_everything()),
    )
    assert upper.exists() and lower.exists()
    assert not os.path.samefile(upper, lower)
    assert path_lookup_key(upper) != path_lookup_key(lower)

    plan = build_signing_plan(
        [upper, lower],
        {upper: "pw-upper", lower: "pw-lower"},
        _defaults(),
        overrides={upper: SigningPlanOverride(skip=True)},
    )
    upper_entry, lower_entry = plan.entries
    assert upper_entry.status == "skipped"
    assert upper_entry.field_name == "Upper"
    assert lower_entry.status == "ready"
    assert lower_entry.field_name == "Lower"

    from unittest.mock import MagicMock

    from pdfsigner.core.signer.batch_manager import BatchManager
    from pdfsigner.core.signer.pdf_signer import SigningResult

    ready_plan = build_signing_plan(
        [upper, lower],
        {upper: "pw-upper", lower: "pw-lower"},
        _defaults(),
    )
    captured: list[str | None] = []

    def fake_sign(input_path, **kwargs):
        captured.append(kwargs.get("password"))
        return SigningResult(success=True, input_path=input_path, output_path=tmp_path / "out.pdf")

    mock_signer = MagicMock()
    mock_signer.sign_pdf.side_effect = fake_sign
    manager = BatchManager(signer=MagicMock())
    monkeypatch.setattr(manager, "_get_signer", lambda: mock_signer)

    result = manager.sign_plan(
        ready_plan,
        {upper: "pw-upper", lower: "pw-lower"},
        None,
        overwrite=False,
    )

    assert result.successful == 2
    assert captured == ["pw-upper", "pw-lower"]


def test_revalidation_structured_codes_auth_permissions_and_bounds(tmp_path: Path) -> None:
    restricted = fitz.open()
    page = restricted.new_page(width=612, height=792)
    page.insert_text((72, 72), "No fields")
    encrypted = tmp_path / "restricted_new.pdf"
    encrypted_path_restricted = int(fitz.PDF_PERM_PRINT | fitz.PDF_PERM_COPY)
    restricted.save(
        str(encrypted),
        encryption=fitz.PDF_ENCRYPT_AES_256,
        owner_pw=OWNER_PASSWORD,
        user_pw=USER_PASSWORD,
        permissions=encrypted_path_restricted,
    )
    restricted.close()

    encrypted_plan = build_signing_plan(
        [encrypted],
        {encrypted: OWNER_PASSWORD},
        _defaults(appearance=SignatureAppearance(visible=False)),
    )
    encrypted_entry = encrypted_plan.entries[0]
    assert encrypted_entry.status == "ready"

    assert revalidate_plan_entry(encrypted_entry, OWNER_PASSWORD).ok is True
    wrong = revalidate_plan_entry(encrypted_entry, WRONG_PASSWORD)
    assert wrong.ok is False and wrong.code == "password_incorrect"
    assert WRONG_PASSWORD not in wrong.message
    missing = revalidate_plan_entry(encrypted_entry, None)
    assert missing.ok is False and missing.code == "password_required"
    denied = revalidate_plan_entry(encrypted_entry, USER_PASSWORD)
    assert denied.ok is False and denied.code == "permission_denied"

    plain = _make_text_pdf(tmp_path / "plain.pdf", labels=[(0, (72, 72), "Text")])
    placement = Placement(0, (80, 200, 260, 270), "manual")
    plain_plan = build_signing_plan(
        [plain],
        {},
        _defaults(),
        overrides={plain: SigningPlanOverride(target="new", placement=placement)},
    )
    entry = plain_plan.entries[0]
    assert entry.status == "ready"
    assert revalidate_plan_entry(entry).ok is True

    out_of_page = replace(entry, placement=Placement(1, placement.rect, "manual"))
    bad_page = revalidate_plan_entry(out_of_page)
    assert bad_page.ok is False and bad_page.code == "placement_out_of_bounds"
    assert "out of range" in bad_page.message.lower()

    outside = replace(entry, placement=Placement(0, (900, 900, 1000, 950), "manual"))
    bad_rect = revalidate_plan_entry(outside)
    assert bad_rect.ok is False and bad_rect.code == "placement_out_of_bounds"
    assert "bounds" in bad_rect.message.lower()

    missing_placement = replace(entry, placement=None)
    missing_result = revalidate_plan_entry(missing_placement)
    assert missing_result.ok is False and missing_result.code == "placement_missing"


def test_revalidation_structured_field_and_file_codes(tmp_path: Path) -> None:
    form = _make_form_pdf(tmp_path / "form.pdf", [{"name": "Sig1"}])
    entry = build_signing_plan([form], {}, _defaults()).entries[0]
    missing_target = replace(entry, field_name="NoSuchField")
    result = revalidate_plan_entry(missing_target)
    assert result.ok is False and result.code == "field_missing"

    form.write_bytes(form.read_bytes() + b"\n% changed\n")
    stale = revalidate_plan_entry(entry)
    assert stale.ok is False and stale.code == "file_changed"
    form.unlink()
    gone = revalidate_plan_entry(entry)
    assert gone.ok is False and gone.code == "file_missing"

    assert redact_secret("error with secret-value", "secret-value") == ("error with [REDACTED]")


def test_sign_plan_redacts_password_from_signer_exception(monkeypatch, tmp_path: Path) -> None:
    from unittest.mock import MagicMock

    from pdfsigner.core.signer.batch_manager import BatchManager

    plain = _make_text_pdf(tmp_path / "plain.pdf", labels=[(0, (72, 200), "Firma:")])
    plan = build_signing_plan([plain], {}, _defaults())
    secret = "very-secret-pdf-password"  # noqa: S105
    mock_signer = MagicMock()
    mock_signer.sign_pdf.side_effect = RuntimeError(f"failure containing {secret}")
    manager = BatchManager(signer=MagicMock())
    monkeypatch.setattr(manager, "_get_signer", lambda: mock_signer)

    result = manager.sign_plan(plan, {plain: secret}, None, overwrite=False)

    assert result.failed == 1
    error = result.results[0].error or ""
    assert secret not in error
    assert "[REDACTED]" in error


def test_build_signing_plan_clears_password_map_when_files_iteration_raises(
    monkeypatch,
) -> None:
    from pdfsigner.core.signer import signing_plan as signing_plan_module

    captured: dict[str, dict] = {}
    original = signing_plan_module._normalize_password_map

    def capture(passwords, target=None):
        result = original(passwords, target)
        captured["map"] = result
        return result

    monkeypatch.setattr(signing_plan_module, "_normalize_password_map", capture)

    class BadFiles:
        def __iter__(self):
            raise RuntimeError("iteration failed")

    secret = "plan-password-secret"  # noqa: S105
    with pytest.raises(RuntimeError, match="iteration failed"):
        build_signing_plan(
            BadFiles(),
            {Path("secret.pdf"): secret},
            _defaults(),
        )
    assert captured["map"] == {}


def test_build_signing_plan_clears_password_map_when_password_mapping_raises(
    monkeypatch, tmp_path: Path
) -> None:
    from pdfsigner.core.signer import signing_plan as signing_plan_module

    captured: dict[str, dict] = {}
    original = signing_plan_module._normalize_password_map

    def capture(passwords, target=None):
        if target is not None:
            captured["map"] = target
        result = original(passwords, target)
        captured["map"] = result
        return result

    monkeypatch.setattr(signing_plan_module, "_normalize_password_map", capture)

    class BadPasswords(dict):
        def items(self):
            yield Path("secret.pdf"), "plan-password-secret"
            raise RuntimeError("items failed")

    plain = _make_text_pdf(tmp_path / "plain.pdf", labels=[(0, (72, 200), "Firma:")])
    with pytest.raises(RuntimeError, match="items failed"):
        build_signing_plan(
            [plain],
            BadPasswords({Path("placeholder.pdf"): "placeholder"}),
            _defaults(),
        )
    assert captured["map"] == {}


def test_custom_position_preference_and_rotation_field_placement(tmp_path: Path) -> None:
    rotated = _make_form_pdf(
        tmp_path / "rotated.pdf",
        [{"name": "Sig1", "rect": (100, 200, 250, 260)}],
        rotation=90,
    )
    entry = build_signing_plan([rotated], {}, _defaults()).entries[0]
    assert entry.status == "ready"
    assert entry.placement == Placement(0, (100, 200, 250, 260), "field")

    plain = _make_text_pdf(tmp_path / "plain.pdf", labels=[(0, (72, 72), "Text")])
    from pdfsigner.core.pdf_analyzer.page_geometry import CustomPosition

    appearance = SignatureAppearance(
        visible=True,
        position_preference=PositionPreference.CUSTOM,
        custom_position=CustomPosition(0.5, 0.5),
    )
    custom = build_signing_plan([plain], {}, _defaults(appearance=appearance)).entries[0]
    assert custom.status == "ready"
    assert custom.placement is not None
    assert custom.placement.source == "free_space"


def test_new_plan_and_label_strings_exist_in_all_locale_catalogs() -> None:
    import ast
    import gettext
    import re

    root = Path(__file__).resolve().parents[2]
    sources = [
        root / "src/pdfsigner/core/signer/signing_plan.py",
        root / "src/pdfsigner/core/pdf_analyzer/label_anchor.py",
        root / "src/pdfsigner/core/signer/batch_manager.py",
    ]
    msgids: set[str] = set()
    for source in sources:
        tree = ast.parse(source.read_text(encoding="utf-8"))

        class Visitor(ast.NodeVisitor):
            def visit_Call(self, node: ast.Call) -> None:
                if isinstance(node.func, ast.Name) and node.func.id == "_":
                    arg = node.args[0]
                    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
                        msgids.add(arg.value)
                self.generic_visit(node)

        Visitor().visit(tree)
    assert msgids
    for lang in ("en", "es", "pt", "fr", "de"):
        mo_path = root / f"src/pdfsigner/i18n/locales/{lang}/LC_MESSAGES/pdfsigner.mo"
        with mo_path.open("rb") as handle:
            catalog = gettext.GNUTranslations(handle)
        entries = catalog._catalog  # type: ignore[attr-defined]
        missing = sorted(msgid for msgid in msgids if msgid not in entries)
        assert missing == [], (lang, missing)
        for msgid in msgids:
            translated = entries[msgid]
            assert isinstance(translated, str) and translated
            assert len(re.findall(r"\{\}", translated)) == len(re.findall(r"\{\}", msgid))
