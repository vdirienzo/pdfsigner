"""Real integration tests for batch signing plans and reviewed placements."""

from __future__ import annotations

import io
from dataclasses import replace
from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from PIL import Image
from pyhanko.pdf_utils.crypt import AuthStatus
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import (
    ArrayObject,
    ByteStringObject,
    DictionaryObject,
    NumberObject,
    pdf_name,
    pdf_string,
)
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign.fields import (
    SeedLockDocument,
    SigSeedSubFilter,
    SigSeedValFlags,
    SigSeedValueSpec,
)
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.pdf_analyzer.page_geometry import pdf_box_to_display_rect
from pdfsigner.core.signer.batch_manager import BatchManager
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance
from pdfsigner.core.signer.signature_fields import list_signature_fields
from pdfsigner.core.signer.signing_plan import (
    Placement,
    SigningDefaults,
    SigningPlanOverride,
    build_signing_plan,
    file_fingerprint,
    verify_plan_entry_before_signing,
)
from tests.fixtures.test_certificates import create_basic_pkcs12

OWNER_PASSWORD = "owner-secret"  # noqa: S105
USER_PASSWORD = "user-secret"  # noqa: S105
WRONG_PASSWORD = "wrong-password"  # noqa: S105
DEJAVU_FONT = Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf")


def _settings(**overrides):
    values = {
        "output_suffix": "_signed",
        "output_overwrite": False,
        "ltv_enabled": False,
        "ltv_fail_open": True,
        "ltv_ocsp_timeout": 10,
        "ltv_crl_timeout": 30,
        "ltv_prefer_ocsp": True,
        "archive_ts_enabled": False,
        "archive_ts_auto": False,
        "tsa_url": "",
        "archive_ts_tsa_urls": [],
        "signature_template": "",
        "auto_verify_after_signing": False,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.fixture(autouse=True)
def _patch_signing_environment(monkeypatch):
    settings = _settings()
    monkeypatch.setattr("pdfsigner.core.signer.pdf_signer.get_settings", lambda: settings)
    monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
    monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)
    return settings


@pytest.fixture(scope="module")
def p12_signer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("batch_plan_signer")
    path, password = create_basic_pkcs12(directory / "signer.p12")
    return create_pkcs12_signer(path, password)


# --- PDF builders --------------------------------------------------------------


def _png_bytes() -> bytes:
    buffer = io.BytesIO()
    Image.new("RGB", (40, 40), (180, 40, 40)).save(buffer, format="PNG")
    return buffer.getvalue()


def _insert_label(page: fitz.Page, point: tuple[float, float], text: str) -> None:
    if any(ord(char) > 127 for char in text):
        if not DEJAVU_FONT.exists():
            pytest.skip("DejaVuSans font required")
        page.insert_text(point, text, fontsize=12, fontname="dejavu", fontfile=str(DEJAVU_FONT))
    else:
        page.insert_text(point, text, fontsize=12)


def _make_text_pdf(
    path: Path,
    *,
    labels: list[tuple[int, tuple[float, float], str]] | None = None,
    pages: int = 1,
    image_only: bool = False,
    rotation: int = 0,
    cropbox: tuple[float, float, float, float] | None = None,
    encryption: tuple[str, str, int] | None = None,
) -> Path:
    doc = fitz.open()
    for _ in range(pages):
        page = doc.new_page(
            width=612 if cropbox is None else 400, height=792 if cropbox is None else 600
        )
        if cropbox is not None:
            page.set_cropbox(fitz.Rect(cropbox))
        if rotation:
            page.set_rotation(rotation)
    if image_only:
        doc[0].insert_image(fitz.Rect(100, 100, 300, 250), stream=_png_bytes())
    for page_index, point, text in labels or []:
        _insert_label(doc[page_index], point, text)
    save_kwargs: dict = {}
    if encryption is not None:
        owner, user, permissions = encryption
        save_kwargs = {
            "encryption": fitz.PDF_ENCRYPT_AES_256,
            "owner_pw": owner,
            "user_pw": user,
            "permissions": permissions,
        }
    doc.save(str(path), **save_kwargs)
    doc.close()
    return path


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
    rect: tuple[float, float, float, float] = (100, 100, 300, 150),
    readonly: bool = False,
    signed: bool = False,
    seed=None,
) -> DictionaryObject:
    field = DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Annot"),
            pdf_name("/Subtype"): pdf_name("/Widget"),
            pdf_name("/FT"): pdf_name("/Sig"),
            pdf_name("/T"): pdf_string(name),
            pdf_name("/Rect"): ArrayObject([NumberObject(v) for v in rect]),
            pdf_name("/P"): page_ref,
            pdf_name("/Ff"): NumberObject(1 if readonly else 0),
            pdf_name("/F"): NumberObject(4),
        }
    )
    if seed is not None:
        field[pdf_name("/SV")] = seed.as_pdf_object()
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
    fields: list[dict],
    *,
    rotation: int = 0,
    encryption: tuple[str, str, StandardPermissions] | None = None,
) -> Path:
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer, rotation=rotation)
    refs = []
    for spec in fields:
        options = dict(spec)
        field = _field_dict(
            page_ref,
            options.pop("name"),
            rect=options.pop("rect", (100, 100, 300, 150)),
            readonly=options.pop("readonly", False),
            signed=options.pop("signed", False),
            seed=options.pop("seed", None),
        )
        if "/SV" in field:
            field[pdf_name("/SV")] = writer.add_object(field[pdf_name("/SV")])
        ref = writer.add_object(field)
        page[pdf_name("/Annots")].append(ref)
        refs.append(ref)
    writer.root[pdf_name("/AcroForm")] = DictionaryObject({pdf_name("/Fields"): ArrayObject(refs)})
    if encryption is not None:
        owner, user, permissions = encryption
        writer.encrypt(owner, user, perms=permissions)
    with path.open("wb") as output:
        writer.write(output)
    return path


def _make_locked_pdf(path: Path) -> Path:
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
    locked_field = _field_dict(page_ref, "Locked")
    refs = []
    for field in (cert_field, locked_field):
        ref = writer.add_object(field)
        page[pdf_name("/Annots")].append(ref)
        refs.append(ref)
    writer.root[pdf_name("/AcroForm")] = DictionaryObject({pdf_name("/Fields"): ArrayObject(refs)})
    with path.open("wb") as output:
        writer.write(output)
    return path


def _appearance(*, visible: bool = True) -> SignatureAppearance:
    return SignatureAppearance(visible=visible, page="last", width_mm=50, height_mm=20)


def _defaults(**overrides) -> SigningDefaults:
    values = {"appearance": _appearance()}
    values.update(overrides)
    return SigningDefaults(**values)


def _assert_valid_signature(
    path: Path,
    signer,
    *,
    password: str | None = None,
    expected_count: int = 1,
) -> list:
    context = ValidationContext(trust_roots=[signer.signing_cert])
    with path.open("rb") as handle:
        reader = PdfFileReader(handle, strict=False)
        if password is not None:
            reader.decrypt(password)
        signatures = list(reader.embedded_regular_signatures)
        assert len(signatures) == expected_count
        for signature in signatures:
            status = validate_pdf_signature(signature, signer_validation_context=context)
            assert status.intact is True
            assert status.valid is True
        return signatures


def _auth_flags(path: Path, password: str):
    with path.open("rb") as handle:
        reader = PdfFileReader(handle, strict=False)
        auth = reader.decrypt(password)
        return auth.status, auth.permission_flags


# --- Mixed plan resolution and execution --------------------------------------


def test_mixed_real_pdfs_plan_resolution_and_execution(tmp_path: Path, p12_signer) -> None:
    single = _make_form_pdf(tmp_path / "single.pdf", [{"name": "Sig1"}])
    ambiguous = _make_form_pdf(
        tmp_path / "ambiguous.pdf",
        [{"name": "A"}, {"name": "B", "rect": (50, 50, 150, 100)}],
    )
    labelled = _make_text_pdf(tmp_path / "labelled.pdf", labels=[(0, (72, 200), "Firma:")])
    free_space = _make_text_pdf(
        tmp_path / "free_space.pdf", labels=[(0, (72, 72), "Invoice without label")]
    )
    image_only = _make_text_pdf(tmp_path / "image_only.pdf", image_only=True)
    skipped = _make_text_pdf(tmp_path / "skipped.pdf", labels=[(0, (72, 72), "Skip me")])
    filled = _make_form_pdf(tmp_path / "filled.pdf", [{"name": "Signed", "signed": True}])
    readonly = _make_form_pdf(tmp_path / "readonly.pdf", [{"name": "RO", "readonly": True}])
    locked = _make_locked_pdf(tmp_path / "locked.pdf")
    seed = SigSeedValueSpec(
        flags=SigSeedValFlags.SUBFILTER | SigSeedValFlags.DIGEST_METHOD,
        subfilters=[SigSeedSubFilter.PADES],
        digest_methods=["sha256"],
        timestamp_required=True,
        lock_document=SeedLockDocument.LOCK,
    )
    seeded = _make_form_pdf(tmp_path / "seeded.pdf", [{"name": "Seeded", "seed": seed}])
    encrypted = _make_form_pdf(
        tmp_path / "encrypted.pdf",
        [{"name": "EncSig"}],
        encryption=(OWNER_PASSWORD, USER_PASSWORD, StandardPermissions.allow_everything()),
    )
    missing = tmp_path / "missing.pdf"

    files = [
        single,
        ambiguous,
        labelled,
        free_space,
        image_only,
        skipped,
        filled,
        readonly,
        locked,
        seeded,
        encrypted,
        missing,
    ]
    originals = {path: path.read_bytes() for path in files if path.exists()}
    plan = build_signing_plan(
        files,
        {encrypted: WRONG_PASSWORD},
        _defaults(),
        overrides={skipped: SigningPlanOverride(target="skip")},
    )
    by_path = {entry.input_path: entry for entry in plan.entries}

    assert by_path[single].target == "field"
    assert by_path[single].status == "ready"
    assert by_path[single].field_name == "Sig1"
    assert by_path[single].placement == Placement(0, (100, 100, 300, 150), "field")
    assert by_path[single].fingerprint == file_fingerprint(single)
    assert by_path[single].output_hint == tmp_path / "single_signed.pdf"

    assert by_path[ambiguous].status == "needs_choice"
    assert by_path[ambiguous].target == "field"
    assert by_path[ambiguous].field_name is None
    assert by_path[ambiguous].placement is None
    assert any("A" in reason and "B" in reason for reason in by_path[ambiguous].blockers)

    for path, expected_source in (
        (labelled, "label"),
        (free_space, "free_space"),
        (image_only, "free_space"),
    ):
        entry = by_path[path]
        assert entry.target == "new"
        assert entry.status == "ready"
        assert entry.placement is not None
        assert entry.placement.source == expected_source
    assert any("label" in warning.lower() for warning in by_path[free_space].warnings)
    assert any("low confidence" in warning.lower() for warning in by_path[image_only].warnings)

    assert by_path[skipped].status == "skipped"
    assert by_path[skipped].target == "new"
    assert "signed" in " ".join(by_path[filled].blockers).lower()
    assert by_path[filled].target == "blocked"
    assert "read-only" in " ".join(by_path[readonly].blockers).lower()
    assert by_path[locked].target == "blocked"
    assert "locked" in " ".join(by_path[locked].blockers).lower()
    assert by_path[locked].placement is None
    assert "seed" in " ".join(by_path[seeded].blockers).lower()
    assert by_path[seeded].target == "blocked"
    assert by_path[encrypted].target == "blocked"
    assert "incorrect" in " ".join(by_path[encrypted].blockers).lower()
    assert by_path[missing].target == "blocked"
    assert by_path[missing].fingerprint == (0, 0)
    assert "not found" in " ".join(by_path[missing].blockers).lower()
    for blocked_path in (filled, readonly, locked, seeded, encrypted, missing):
        assert by_path[blocked_path].status == "blocked"
        assert by_path[blocked_path].placement is None
        assert by_path[blocked_path].field_name is None
        assert by_path[blocked_path].output_hint is None
    # Changing a wrong password to missing keeps the password blocker explicit.
    missing_pw_plan = build_signing_plan([encrypted], {}, _defaults())
    assert missing_pw_plan.entries[0].status == "blocked"
    assert any("password" in reason.lower() for reason in missing_pw_plan.entries[0].blockers)

    progress_calls = []
    manager = BatchManager(signer=p12_signer)
    result = manager.sign_plan(
        plan,
        {encrypted: WRONG_PASSWORD},
        progress_calls.append,
        overwrite=False,
    )

    # Ready entries: single, labelled, free_space, image_only.
    assert result.total == len(files)
    assert result.successful == 4
    assert result.failed == 0
    assert result.skipped == 8
    assert len(result.skipped_files) == 8
    assert result.get_failed_files() == []
    assert progress_calls and progress_calls[-1].skipped == 8
    assert progress_calls[-1].completed == 4
    assert progress_calls[-1].failed == 0

    successful_results = [r for r in result.results if r.success]
    assert len(successful_results) == 4
    for signing_result in successful_results:
        assert signing_result.output_path is not None
        assert signing_result.output_path.exists()
        assert signing_result.output_path == by_path[signing_result.input_path].output_hint
        _assert_valid_signature(signing_result.output_path, p12_signer)

    # Signed new fields use the reviewed placement geometry exactly.
    for input_path in (labelled, free_space, image_only):
        entry = by_path[input_path]
        output = next(r.output_path for r in successful_results if r.input_path == input_path)
        fields = list_signature_fields(output)
        signed_field = next(field for field in fields if field.is_signed)
        assert entry.placement is not None
        assert signed_field.page_index == entry.placement.page_index
        for actual, expected in zip(signed_field.rect or (), entry.placement.rect, strict=True):
            assert actual == pytest.approx(expected, abs=0.01)
    single_output = next(r.output_path for r in successful_results if r.input_path == single)
    single_field = next(field for field in list_signature_fields(single_output) if field.is_signed)
    assert single_field.name == "Sig1"

    # Blocked/skipped files were not touched and produced no outputs.
    for input_path in (skipped, filled, readonly, locked, seeded, encrypted, missing):
        assert not input_path.exists() or input_path.read_bytes() == originals[input_path]
    for blocked_input in (filled, readonly, locked, seeded, encrypted):
        assert not list(tmp_path.glob(f"{blocked_input.stem}_signed*.pdf"))
    assert not list(tmp_path.glob("skipped_signed*.pdf"))
    assert not list(tmp_path.glob("ambiguous_signed*.pdf"))
    assert not (tmp_path / "missing_signed.pdf").exists()


# --- Stale fingerprints / target revalidation ---------------------------------


def test_stale_fingerprint_fails_only_that_entry_without_fallback(
    tmp_path: Path, p12_signer
) -> None:
    first = _make_form_pdf(tmp_path / "first.pdf", [{"name": "Sig1"}])
    second = _make_text_pdf(tmp_path / "second.pdf", labels=[(0, (72, 200), "Firma:")])
    plan = build_signing_plan([first, second], {}, _defaults())
    first_original = first.read_bytes()
    first.write_bytes(first_original + b"\n% changed after plan\n")

    result = BatchManager(signer=p12_signer).sign_plan(plan, {}, None, overwrite=False)

    assert result.total == 2
    assert result.successful == 1
    assert result.failed == 1
    assert result.skipped == 0
    failed_result, successful_result = result.results
    assert failed_result.success is False
    assert failed_result.input_path == first
    assert failed_result.output_path is None
    assert failed_result.error_code == "file_changed"
    assert "changed" in (failed_result.error or "").lower()
    assert not list(tmp_path.glob("first_signed*.pdf"))
    assert first.read_bytes() == first_original + b"\n% changed after plan\n"

    assert successful_result.success is True
    assert successful_result.output_path == tmp_path / "second_signed.pdf"
    _assert_valid_signature(successful_result.output_path, p12_signer)


def test_revalidation_rejects_missing_target_without_creating_new_field(
    tmp_path: Path, p12_signer
) -> None:
    pdf = _make_form_pdf(tmp_path / "form.pdf", [{"name": "Sig1"}])
    plan = build_signing_plan([pdf], {}, _defaults())
    entry = plan.entries[0]
    stale_target = replace(entry, field_name="MissingField")
    stale_plan = replace(plan, entries=(stale_target,))

    reason = verify_plan_entry_before_signing(stale_target)
    assert reason is not None
    assert "no longer available" in reason.lower()

    result = BatchManager(signer=p12_signer).sign_plan(stale_plan, {}, None, overwrite=False)
    assert result.successful == 0
    assert result.failed == 1
    assert result.skipped == 0
    assert result.results[0].output_path is None
    assert result.results[0].error_code == "field_missing"
    assert not list(tmp_path.glob("form_signed*.pdf"))


def test_contradictory_field_placement_plan_is_blocked_and_not_signed(
    tmp_path: Path, p12_signer
) -> None:
    pdf = _make_form_pdf(tmp_path / "form.pdf", [{"name": "Sig1"}])
    original = pdf.read_bytes()
    placement = Placement(0, (80, 200, 260, 270), "manual")
    plan = build_signing_plan(
        [pdf],
        {},
        _defaults(),
        overrides={pdf: SigningPlanOverride(target="field", placement=placement)},
    )
    entry = plan.entries[0]
    assert entry.status == "blocked"
    assert entry.target == "blocked"
    assert entry.blockers

    result = BatchManager(signer=p12_signer).sign_plan(plan, {}, None, overwrite=False)
    assert result.successful == 0
    assert result.failed == 0
    assert result.skipped == 1
    assert not list(tmp_path.glob("form_signed*.pdf"))
    assert pdf.read_bytes() == original


# --- Explicit placement / label placement equals signed box -------------------


def test_explicit_placement_equals_signed_box_and_preview(tmp_path: Path, p12_signer) -> None:
    pdf = _make_text_pdf(tmp_path / "manual.pdf", labels=[(0, (72, 72), "Document")])
    placement = Placement(0, (80.0, 200.0, 260.0, 270.0), "manual")
    plan = build_signing_plan(
        [pdf],
        {},
        _defaults(),
        overrides={pdf: SigningPlanOverride(target="new", placement=placement)},
    )
    assert plan.entries[0].placement == placement

    result = BatchManager(signer=p12_signer).sign_plan(plan, {}, None, overwrite=False)

    assert result.successful == 1
    output = result.results[0].output_path
    assert output is not None
    fields = list_signature_fields(output)
    signed = next(field for field in fields if field.is_signed)
    assert signed.page_index == placement.page_index
    assert signed.rect is not None
    for actual, expected in zip(signed.rect, placement.rect, strict=True):
        assert actual == pytest.approx(expected, abs=0.01)
    with fitz.open(str(output)) as doc:
        page = doc[0]
        widget = next(iter(page.widgets()))
        assert pdf_box_to_display_rect(page, placement.rect) == pytest.approx(tuple(widget.rect))
    _assert_valid_signature(output, p12_signer)


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_explicit_placement_on_rotated_cropbox_page_matches_signed_box(
    tmp_path: Path, p12_signer, rotation: int
) -> None:
    pdf = _make_text_pdf(
        tmp_path / f"rotated_{rotation}.pdf",
        labels=[(0, (60, 80), "Doc")],
        rotation=rotation,
        cropbox=(50, 100, 350, 500),
    )
    placement = Placement(0, (100.0, 200.0, 220.0, 260.0), "manual")
    plan = build_signing_plan(
        [pdf],
        {},
        _defaults(),
        overrides={pdf: SigningPlanOverride(target="new", placement=placement)},
    )
    result = BatchManager(signer=p12_signer).sign_plan(plan, {}, None, overwrite=False)

    assert result.successful == 1, result.results[0].error
    output = result.results[0].output_path
    assert output is not None
    signed = next(field for field in list_signature_fields(output) if field.is_signed)
    assert signed.page_index == 0
    assert signed.rect is not None
    for actual, expected in zip(signed.rect, placement.rect, strict=True):
        assert actual == pytest.approx(expected, abs=0.01)
    with fitz.open(str(output)) as doc:
        page = doc[0]
        widget = next(iter(page.widgets()))
        matrix = page.rotation_matrix
        p0 = fitz.Point(widget.rect.x0, widget.rect.y0) * matrix
        p1 = fitz.Point(widget.rect.x1, widget.rect.y1) * matrix
        widget_display = (
            min(p0.x, p1.x),
            min(p0.y, p1.y),
            max(p0.x, p1.x),
            max(p0.y, p1.y),
        )
        assert widget_display == pytest.approx(
            pdf_box_to_display_rect(page, placement.rect), abs=0.01
        )
    _assert_valid_signature(output, p12_signer)


def test_label_placement_equals_signed_box_and_widget_preview(tmp_path: Path, p12_signer) -> None:
    pdf = _make_text_pdf(tmp_path / "label.pdf", labels=[(0, (72, 200), "Firma:")])
    plan = build_signing_plan([pdf], {}, _defaults())
    entry = plan.entries[0]
    assert entry.placement is not None
    assert entry.placement.source == "label"

    result = BatchManager(signer=p12_signer).sign_plan(plan, {}, None, overwrite=False)
    assert result.successful == 1, result.results[0].error
    output = result.results[0].output_path
    signed = next(field for field in list_signature_fields(output) if field.is_signed)
    assert signed.rect is not None
    for actual, expected in zip(signed.rect, entry.placement.rect, strict=True):
        assert actual == pytest.approx(expected, abs=0.01)
    with fitz.open(str(output)) as doc:
        page = doc[0]
        widget = next(iter(page.widgets()))
        assert pdf_box_to_display_rect(page, entry.placement.rect) == pytest.approx(
            tuple(widget.rect), abs=0.01
        )
    _assert_valid_signature(output, p12_signer)


# --- Prior signatures, encryption, permissions -------------------------------


def test_prior_signature_is_preserved_with_explicit_new_target(tmp_path: Path, p12_signer) -> None:
    source = _make_text_pdf(tmp_path / "source.pdf", labels=[(0, (72, 72), "Original")])
    first_output = tmp_path / "first.pdf"
    first = PDFSigner(signer=p12_signer).sign_pdf(
        source,
        output_path=first_output,
        appearance=_appearance(visible=False),
        embed_ltv=False,
    )
    assert first.success is True, first.error
    first_bytes = first_output.read_bytes()

    # Automatic plan refuses to silently create another field over an existing
    # signed /Sig field...
    blocked_entry = build_signing_plan([first_output], {}, _defaults()).entries[0]
    assert blocked_entry.status == "blocked"
    assert blocked_entry.target == "blocked"

    # ...but an explicit new target is allowed and signs incrementally.
    plan = build_signing_plan(
        [first_output],
        {},
        _defaults(appearance=_appearance(visible=False)),
        overrides={first_output: SigningPlanOverride(target="new")},
    )
    assert plan.entries[0].target == "new"
    result = BatchManager(signer=p12_signer).sign_plan(plan, {}, None, overwrite=False)
    assert result.successful == 1, result.results[0].error
    second_output = result.results[0].output_path
    assert second_output is not None
    assert second_output.read_bytes().startswith(first_bytes)
    assert first_output.read_bytes() == first_bytes
    signatures = _assert_valid_signature(second_output, p12_signer, expected_count=2)
    assert [signature.field_name for signature in signatures] == ["Signature1", "Signature2"]


def test_encrypted_pdfs_plan_checks_passwords_permissions_and_preserves_encryption(
    tmp_path: Path, p12_signer
) -> None:
    allowed = StandardPermissions.allow_everything()
    encrypted_field = _make_form_pdf(
        tmp_path / "encrypted_field.pdf",
        [{"name": "Sig1"}],
        encryption=(OWNER_PASSWORD, USER_PASSWORD, allowed),
    )
    encrypted_label = _make_text_pdf(
        tmp_path / "encrypted_label.pdf",
        labels=[(0, (72, 200), "Firma:")],
        encryption=(
            OWNER_PASSWORD,
            USER_PASSWORD,
            int(
                fitz.PDF_PERM_PRINT
                | fitz.PDF_PERM_MODIFY
                | fitz.PDF_PERM_COPY
                | fitz.PDF_PERM_ANNOTATE
                | fitz.PDF_PERM_FORM
            ),
        ),
    )
    restricted = StandardPermissions.ALLOW_PRINTING
    restricted_pdf = _make_form_pdf(
        tmp_path / "restricted.pdf",
        [{"name": "Sig1"}],
        encryption=(OWNER_PASSWORD, USER_PASSWORD, restricted),
    )

    originals = {
        path: path.read_bytes() for path in (encrypted_field, encrypted_label, restricted_pdf)
    }
    plan = build_signing_plan(
        [encrypted_field, encrypted_label],
        {encrypted_field: USER_PASSWORD, encrypted_label: USER_PASSWORD},
        _defaults(),
    )
    assert [entry.status for entry in plan.entries] == ["ready", "ready"]
    assert plan.entries[0].target == "field"
    assert plan.entries[1].target == "new"
    assert plan.entries[1].placement is not None
    assert plan.entries[1].placement.source == "label"
    assert USER_PASSWORD not in repr(plan)
    assert OWNER_PASSWORD not in repr(plan)

    result = BatchManager(signer=p12_signer).sign_plan(
        plan,
        {encrypted_field: USER_PASSWORD, encrypted_label: USER_PASSWORD},
        None,
        overwrite=False,
    )
    assert result.successful == 2
    assert result.failed == 0
    assert result.skipped == 0
    for sign_result in result.results:
        output = sign_result.output_path
        assert output is not None
        original = originals[sign_result.input_path]
        assert output.read_bytes().startswith(original)
        assert sign_result.input_path.read_bytes() == original
        status, flags = _auth_flags(output, USER_PASSWORD)
        assert status is AuthStatus.USER
        assert flags == _auth_flags(sign_result.input_path, USER_PASSWORD)[1]
        owner_status, _ = _auth_flags(output, OWNER_PASSWORD)
        assert owner_status is AuthStatus.OWNER
        with output.open("rb") as handle:
            reader = PdfFileReader(handle, strict=False)
            assert reader.encrypted is True
        _assert_valid_signature(output, p12_signer, password=USER_PASSWORD)

    label_output = result.results[1].output_path
    signed = next(
        field
        for field in list_signature_fields(label_output, password=USER_PASSWORD)
        if field.is_signed
    )
    assert signed.rect is not None
    assert signed.rect == pytest.approx(plan.entries[1].placement.rect, abs=0.01)

    # Restricted user is blocked; owner password unlocks the same file.
    user_entry = build_signing_plan(
        [restricted_pdf], {restricted_pdf: USER_PASSWORD}, _defaults()
    ).entries[0]
    assert user_entry.status == "blocked"
    assert user_entry.target == "blocked"
    assert any("permission" in reason.lower() for reason in user_entry.blockers)

    owner_entry = build_signing_plan(
        [restricted_pdf], {restricted_pdf: OWNER_PASSWORD}, _defaults()
    ).entries[0]
    assert owner_entry.status == "ready"
    assert owner_entry.target == "field"
    owner_plan = build_signing_plan([restricted_pdf], {restricted_pdf: OWNER_PASSWORD}, _defaults())
    owner_result = BatchManager(signer=p12_signer).sign_plan(
        owner_plan, {restricted_pdf: OWNER_PASSWORD}, None, overwrite=False
    )
    assert owner_result.successful == 1
    owner_output = owner_result.results[0].output_path
    assert owner_output is not None
    assert owner_output.read_bytes().startswith(originals[restricted_pdf])
    assert _auth_flags(owner_output, OWNER_PASSWORD)[0] is AuthStatus.OWNER
    assert _auth_flags(owner_output, USER_PASSWORD)[1] == restricted
    _assert_valid_signature(owner_output, p12_signer, password=OWNER_PASSWORD)

    # Wrong password plan cannot be executed.
    wrong_plan = build_signing_plan([restricted_pdf], {restricted_pdf: WRONG_PASSWORD}, _defaults())
    wrong_result = BatchManager(signer=p12_signer).sign_plan(
        wrong_plan, {restricted_pdf: WRONG_PASSWORD}, None, overwrite=False
    )
    assert wrong_result.successful == 0
    assert wrong_result.failed == 0
    assert wrong_result.skipped == 1
    assert list(tmp_path.glob("restricted_signed*.pdf")) == [tmp_path / "restricted_signed.pdf"]


# --- Output collisions ---------------------------------------------------------


def test_plan_output_hints_and_signing_avoid_output_collisions(
    tmp_path: Path, monkeypatch, p12_signer
) -> None:
    dir_a = tmp_path / "a"
    dir_b = tmp_path / "b"
    dir_a.mkdir()
    dir_b.mkdir()
    first = _make_text_pdf(dir_a / "same.pdf", labels=[(0, (72, 200), "Firma:")])
    second = _make_text_pdf(dir_b / "same.pdf", labels=[(0, (72, 200), "Signature:")])
    output_dir = tmp_path / "planned_out"
    plan = build_signing_plan(
        [first, second],
        {},
        _defaults(output_dir=output_dir),
    )
    assert [entry.output_hint for entry in plan.entries] == [
        output_dir / "same_signed.pdf",
        output_dir / "same_signed (2).pdf",
    ]
    assert not output_dir.exists()
    monkeypatch.chdir(tmp_path)

    result = BatchManager(signer=p12_signer).sign_plan(plan, {}, None, overwrite=False)

    assert result.successful == 2
    assert [r.output_path for r in result.results] == [
        output_dir / "same_signed.pdf",
        output_dir / "same_signed (2).pdf",
    ]
    assert len({r.output_path for r in result.results}) == 2
    for sign_result in result.results:
        assert sign_result.output_path is not None and sign_result.output_path.exists()
        _assert_valid_signature(sign_result.output_path, p12_signer)

    # Existing output collision is skipped by prediction and execution.
    plain = _make_text_pdf(tmp_path / "existing.pdf", labels=[(0, (72, 200), "Firma:")])
    existing_output = tmp_path / "existing_signed.pdf"
    existing_output.write_bytes(b"previous output")
    plan_existing = build_signing_plan([plain], {}, _defaults())
    assert plan_existing.entries[0].output_hint == tmp_path / "existing_signed (2).pdf"
    result_existing = BatchManager(signer=p12_signer).sign_plan(
        plan_existing, {}, None, overwrite=False
    )
    assert result_existing.successful == 1
    assert result_existing.results[0].output_path == tmp_path / "existing_signed (2).pdf"
    assert existing_output.read_bytes() == b"previous output"

    # Overwrite replaces the base output when explicitly requested.
    plan_overwrite = build_signing_plan([plain], {}, _defaults(overwrite=True))
    assert plan_overwrite.entries[0].output_hint == tmp_path / "existing_signed.pdf"
    result_overwrite = BatchManager(signer=p12_signer).sign_plan(
        plan_overwrite, {}, None, overwrite=True
    )
    assert result_overwrite.successful == 1
    assert result_overwrite.results[0].output_path == existing_output
    assert existing_output.read_bytes() != b"previous output"
    _assert_valid_signature(existing_output, p12_signer)


# --- Multilingual label anchoring end-to-end ----------------------------------


@pytest.mark.parametrize(
    "label",
    [
        "Firma:",
        "Firmado por:",
        "Fdo.",
        "Unterschrift:",
        "Assinatura:",
        "Assinado por:",
        "Signature:",
        "Sign here:",
        "Подпись:",
    ],
)
def test_multilingual_label_plan_signs_reviewed_placement(
    tmp_path: Path, p12_signer, label: str
) -> None:
    pdf = _make_text_pdf(tmp_path / "multilingual.pdf", labels=[(0, (72, 200), label)])
    plan = build_signing_plan([pdf], {}, _defaults())
    entry = plan.entries[0]
    assert entry.target == "new"
    assert entry.status == "ready"
    assert entry.placement is not None
    assert entry.placement.source == "label"

    result = BatchManager(signer=p12_signer).sign_plan(plan, {}, None, overwrite=False)
    assert result.successful == 1, result.results[0].error
    output = result.results[0].output_path
    signed = next(field for field in list_signature_fields(output) if field.is_signed)
    assert signed.rect is not None
    assert signed.rect == pytest.approx(entry.placement.rect, abs=0.01)
    _assert_valid_signature(output, p12_signer)


def test_invisible_plan_target_signs_without_placement(tmp_path: Path, p12_signer) -> None:
    pdf = _make_text_pdf(tmp_path / "invisible.pdf", labels=[(0, (72, 200), "Firma:")])
    plan = build_signing_plan([pdf], {}, _defaults(appearance=_appearance(visible=False)))
    entry = plan.entries[0]
    assert entry.target == "new"
    assert entry.placement is None
    assert entry.appearance is not None and entry.appearance.visible is False
    result = BatchManager(signer=p12_signer).sign_plan(plan, {}, None, overwrite=False)
    assert result.successful == 1, result.results[0].error
    signed = next(
        field for field in list_signature_fields(result.results[0].output_path) if field.is_signed
    )
    assert signed.name == "Signature1"
    _assert_valid_signature(result.results[0].output_path, p12_signer)


def test_skip_override_is_reported_separately_from_failures(tmp_path: Path, p12_signer) -> None:
    signed_pdf = _make_text_pdf(tmp_path / "todo.pdf", labels=[(0, (72, 200), "Firma:")])
    skipped_pdf = _make_text_pdf(tmp_path / "done.pdf", labels=[(0, (72, 200), "Firma:")])
    plan = build_signing_plan(
        [signed_pdf, skipped_pdf],
        {},
        _defaults(),
        overrides={skipped_pdf: {"skip": True}},
    )
    progress = []
    result = BatchManager(signer=p12_signer).sign_plan(plan, {}, progress.append, overwrite=False)
    assert result.total == 2
    assert result.successful == 1
    assert result.failed == 0
    assert result.skipped == 1
    assert result.skipped_files == [(skipped_pdf, "Skipped")]
    assert result.get_skipped_files() == [(skipped_pdf, "Skipped")]
    assert progress[-1].skipped == 1
    assert not list(tmp_path.glob("done_signed*.pdf"))
    assert (tmp_path / "todo_signed.pdf").exists()
