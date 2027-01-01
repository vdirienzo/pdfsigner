"""Unit tests for existing signature field discovery helpers."""

from __future__ import annotations

from dataclasses import FrozenInstanceError, fields
from pathlib import Path

import pytest
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.generic import ArrayObject, NumberObject, pdf_name, pdf_string
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign.fields import (
    FieldMDPAction,
    FieldMDPSpec,
    SeedLockDocument,
    SigSeedSubFilter,
    SigSeedValFlags,
    SigSeedValueSpec,
)

from pdfsigner.core.pdf_security import PDFPasswordRequiredError
from pdfsigner.core.signer.signature_fields import (
    SignatureFieldInfo,
    get_page_rotation,
    list_signature_fields,
    next_free_signature_field_name,
)
from pdfsigner.exceptions import PDFProtectedError

USER_PASSWORD = "user-secret"  # noqa: S105
WRONG_PASSWORD = "wrong-password"  # noqa: S105


def _make_page(writer: PdfFileWriter, rotation: int = 0):
    page = generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Page"),
            pdf_name("/MediaBox"): ArrayObject([NumberObject(value) for value in (0, 0, 612, 792)]),
            pdf_name("/Resources"): generic.DictionaryObject(),
            pdf_name("/Annots"): ArrayObject(),
        }
    )
    if rotation:
        page[pdf_name("/Rotate")] = NumberObject(rotation)
    ref = writer.insert_page(page)
    return ref, page


def _add_field_ref(
    writer: PdfFileWriter,
    page_ref,
    page_dict,
    field: generic.DictionaryObject,
    *,
    add_to_page: bool = True,
):
    field_ref = writer.add_object(field)
    if add_to_page:
        page_dict[pdf_name("/Annots")].append(field_ref)
    return field_ref


def _combined_field(
    page_ref,
    name: str,
    *,
    rect=(100, 100, 300, 150),
    title: str | None = None,
    readonly: bool = False,
):
    field = generic.DictionaryObject(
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
    if title is not None:
        field[pdf_name("/TU")] = pdf_string(title)
    return field


def test_signature_field_info_has_exact_frozen_fields() -> None:
    assert [field.name for field in fields(SignatureFieldInfo)] == [
        "name",
        "title",
        "page_index",
        "rect",
        "is_signed",
        "is_readonly",
        "is_locked",
        "lock_after_signing",
        "seed_subfilters",
        "seed_digests",
        "seed_requires_timestamp",
        "seed_locked_document",
        "rejection_reason",
    ]
    info = SignatureFieldInfo(name="Sig1")
    with pytest.raises(FrozenInstanceError):
        info.name = "Other"  # type: ignore[misc]


def test_list_signature_fields_reports_name_title_page_rect(tmp_path: Path) -> None:
    writer = PdfFileWriter()
    page1_ref, page1 = _make_page(writer)
    page2_ref, page2 = _make_page(writer)
    first = _add_field_ref(
        writer,
        page1_ref,
        page1,
        _combined_field(page1_ref, "First", title="First title"),
    )
    second = _add_field_ref(
        writer,
        page2_ref,
        page2,
        _combined_field(
            page2_ref,
            "Second",
            rect=(10, 20, 110, 70),
            title="Second title",
        ),
    )
    pdf_path = tmp_path / "pages.pdf"
    writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
        {pdf_name("/Fields"): ArrayObject([first, second])}
    )
    with pdf_path.open("wb") as output:
        writer.write(output)

    listed = list_signature_fields(pdf_path)

    assert [(item.name, item.title, item.page_index) for item in listed] == [
        ("First", "First title", 0),
        ("Second", "Second title", 1),
    ]
    assert listed[0].rect == (100.0, 100.0, 300.0, 150.0)
    assert listed[1].rect == (10.0, 20.0, 110.0, 70.0)
    assert all(item.rejection_reason is None for item in listed)
    assert all(not item.is_signed for item in listed)
    assert all(not item.is_readonly for item in listed)
    assert all(not item.is_locked for item in listed)


def test_list_signature_fields_handles_hierarchical_inherited_tu_ff(
    tmp_path: Path,
) -> None:
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer)
    parent = generic.DictionaryObject(
        {
            pdf_name("/T"): pdf_string("Parent"),
            pdf_name("/TU"): pdf_string("Parent title"),
            pdf_name("/Ff"): NumberObject(1),
        }
    )
    parent_ref = writer.add_object(parent)
    child = generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Annot"),
            pdf_name("/Subtype"): pdf_name("/Widget"),
            pdf_name("/FT"): pdf_name("/Sig"),
            pdf_name("/T"): pdf_string("Child"),
            pdf_name("/Rect"): ArrayObject([NumberObject(v) for v in (50, 60, 200, 120)]),
            pdf_name("/P"): page_ref,
            pdf_name("/Parent"): parent_ref,
            pdf_name("/F"): NumberObject(4),
        }
    )
    child_ref = writer.add_object(child)
    parent[pdf_name("/Kids")] = ArrayObject([child_ref])
    page[pdf_name("/Annots")].append(child_ref)
    pdf_path = tmp_path / "hierarchical.pdf"
    writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
        {pdf_name("/Fields"): ArrayObject([parent_ref])}
    )
    with pdf_path.open("wb") as output:
        writer.write(output)

    listed = list_signature_fields(pdf_path)

    assert len(listed) == 1
    info = listed[0]
    assert info.name == "Parent.Child"
    assert info.title == "Parent title"
    assert info.is_readonly is True
    assert info.page_index == 0
    assert info.rect == (50.0, 60.0, 200.0, 120.0)
    assert info.rejection_reason is not None
    assert "read-only" in info.rejection_reason.lower()


def test_list_signature_fields_rejects_multi_widget_field(tmp_path: Path) -> None:
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer)
    widget_refs = []
    for x0 in (100, 300):
        widget = generic.DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Annot"),
                pdf_name("/Subtype"): pdf_name("/Widget"),
                pdf_name("/Rect"): ArrayObject([NumberObject(v) for v in (x0, 100, x0 + 100, 150)]),
                pdf_name("/P"): page_ref,
                pdf_name("/F"): NumberObject(4),
            }
        )
        widget_ref = writer.add_object(widget)
        widget_refs.append(widget_ref)
        page[pdf_name("/Annots")].append(widget_ref)
    field = generic.DictionaryObject(
        {
            pdf_name("/FT"): pdf_name("/Sig"),
            pdf_name("/T"): pdf_string("Multi"),
            pdf_name("/Kids"): ArrayObject(widget_refs),
        }
    )
    field_ref = writer.add_object(field)
    for widget_ref in widget_refs:
        widget_ref.get_object()[pdf_name("/Parent")] = field_ref
    pdf_path = tmp_path / "multi_widget.pdf"
    writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
        {pdf_name("/Fields"): ArrayObject([field_ref])}
    )
    with pdf_path.open("wb") as output:
        writer.write(output)

    listed = list_signature_fields(pdf_path)

    assert len(listed) == 1
    assert listed[0].name == "Multi"
    assert listed[0].rejection_reason is not None
    assert "multiple widgets" in listed[0].rejection_reason.lower()


def test_list_signature_fields_rejects_field_without_rect(tmp_path: Path) -> None:
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer)
    field = generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Annot"),
            pdf_name("/Subtype"): pdf_name("/Widget"),
            pdf_name("/FT"): pdf_name("/Sig"),
            pdf_name("/T"): pdf_string("NoRect"),
            pdf_name("/P"): page_ref,
            pdf_name("/F"): NumberObject(4),
        }
    )
    field_ref = _add_field_ref(writer, page_ref, page, field)
    pdf_path = tmp_path / "no_rect.pdf"
    writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
        {pdf_name("/Fields"): ArrayObject([field_ref])}
    )
    with pdf_path.open("wb") as output:
        writer.write(output)

    listed = list_signature_fields(pdf_path)

    assert len(listed) == 1
    assert listed[0].rejection_reason is not None
    assert "not signable" in listed[0].rejection_reason.lower()
    assert "/rect" in listed[0].rejection_reason.lower()


def test_list_signature_fields_reports_seed_values_and_lock(tmp_path: Path) -> None:
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer)
    seed = SigSeedValueSpec(
        flags=SigSeedValFlags.SUBFILTER | SigSeedValFlags.DIGEST_METHOD,
        subfilters=[SigSeedSubFilter.PADES, SigSeedSubFilter.ADOBE_PKCS7_DETACHED],
        digest_methods=["sha512", "sha256"],
        timestamp_server_url="https://tsa.example.test",
        timestamp_required=True,
        lock_document=SeedLockDocument.LOCK,
    )
    lock = FieldMDPSpec(FieldMDPAction.ALL)
    field = _combined_field(page_ref, "Seeded")
    field[pdf_name("/SV")] = writer.add_object(seed.as_pdf_object())
    field[pdf_name("/Lock")] = writer.add_object(lock.as_sig_field_lock())
    field_ref = _add_field_ref(writer, page_ref, page, field)
    pdf_path = tmp_path / "seeded.pdf"
    writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
        {pdf_name("/Fields"): ArrayObject([field_ref])}
    )
    with pdf_path.open("wb") as output:
        writer.write(output)

    listed = list_signature_fields(pdf_path)

    assert len(listed) == 1
    info = listed[0]
    assert info.seed_subfilters == (
        "/ETSI.CAdES.detached",
        "/adbe.pkcs7.detached",
    )
    assert info.seed_digests == ("sha512", "sha256")
    assert info.seed_requires_timestamp is True
    assert info.seed_locked_document is True
    assert info.lock_after_signing is True
    assert info.rejection_reason is None


def test_list_signature_fields_detects_signed_readonly_and_locked(tmp_path: Path) -> None:
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer)
    signed_sig = generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Sig"),
            pdf_name("/Filter"): pdf_name("/Adobe.PPKLite"),
            pdf_name("/SubFilter"): pdf_name("/ETSI.CAdES.detached"),
            pdf_name("/ByteRange"): ArrayObject([NumberObject(0) for _ in range(4)]),
            pdf_name("/Contents"): generic.ByteStringObject(b"\x00"),
            pdf_name("/Reference"): ArrayObject(
                [
                    generic.DictionaryObject(
                        {
                            pdf_name("/Type"): pdf_name("/SigRef"),
                            pdf_name("/TransformMethod"): pdf_name("/FieldMDP"),
                            pdf_name("/TransformParams"): FieldMDPSpec(
                                FieldMDPAction.INCLUDE, ["Locked"]
                            ).as_transform_params(),
                        }
                    )
                ]
            ),
        }
    )
    signed_field = _combined_field(page_ref, "Signed")
    signed_field[pdf_name("/V")] = writer.add_object(signed_sig)
    readonly_field = _combined_field(page_ref, "ReadOnly", readonly=True)
    locked_field = _combined_field(page_ref, "Locked")
    open_field = _combined_field(page_ref, "Open")
    refs = [
        _add_field_ref(writer, page_ref, page, field)
        for field in (signed_field, readonly_field, locked_field, open_field)
    ]
    pdf_path = tmp_path / "states.pdf"
    writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
        {pdf_name("/Fields"): ArrayObject(refs)}
    )
    with pdf_path.open("wb") as output:
        writer.write(output)

    by_name = {item.name: item for item in list_signature_fields(pdf_path)}

    assert by_name["Signed"].is_signed is True
    assert "signed" in (by_name["Signed"].rejection_reason or "").lower()
    assert by_name["ReadOnly"].is_readonly is True
    assert "read-only" in (by_name["ReadOnly"].rejection_reason or "").lower()
    assert by_name["Locked"].is_locked is True
    assert "locked" in (by_name["Locked"].rejection_reason or "").lower()
    assert by_name["Open"].is_locked is False
    assert by_name["Open"].rejection_reason is None


def test_list_signature_fields_detects_docmdp_no_changes(tmp_path: Path) -> None:
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer)
    cert_sig = generic.DictionaryObject(
        {
            pdf_name("/Type"): pdf_name("/Sig"),
            pdf_name("/ByteRange"): ArrayObject([NumberObject(0) for _ in range(4)]),
            pdf_name("/Contents"): generic.ByteStringObject(b"\x00"),
            pdf_name("/Reference"): ArrayObject(
                [
                    generic.DictionaryObject(
                        {
                            pdf_name("/Type"): pdf_name("/SigRef"),
                            pdf_name("/TransformMethod"): pdf_name("/DocMDP"),
                            pdf_name("/TransformParams"): generic.DictionaryObject(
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
    cert_field = _combined_field(page_ref, "Certified")
    cert_field[pdf_name("/V")] = writer.add_object(cert_sig)
    empty_field = _combined_field(page_ref, "Empty")
    cert_ref = _add_field_ref(writer, page_ref, page, cert_field)
    empty_ref = _add_field_ref(writer, page_ref, page, empty_field)
    pdf_path = tmp_path / "docmdp.pdf"
    writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
        {pdf_name("/Fields"): ArrayObject([cert_ref, empty_ref])}
    )
    with pdf_path.open("wb") as output:
        writer.write(output)

    by_name = {item.name: item for item in list_signature_fields(pdf_path)}

    assert by_name["Empty"].is_locked is True
    assert "locked" in (by_name["Empty"].rejection_reason or "").lower()


def test_list_signature_fields_encrypted_requires_valid_password(tmp_path: Path) -> None:
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer)
    field_ref = _add_field_ref(writer, page_ref, page, _combined_field(page_ref, "EncryptedSig"))
    writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
        {pdf_name("/Fields"): ArrayObject([field_ref])}
    )
    writer.encrypt("owner-secret", USER_PASSWORD)
    pdf_path = tmp_path / "encrypted_form.pdf"
    with pdf_path.open("wb") as output:
        writer.write(output)

    listed = list_signature_fields(pdf_path, password=USER_PASSWORD)
    assert [item.name for item in listed] == ["EncryptedSig"]
    assert listed[0].rejection_reason is None

    with pytest.raises(PDFPasswordRequiredError):
        list_signature_fields(pdf_path)
    with pytest.raises(PDFPasswordRequiredError):
        list_signature_fields(pdf_path, password=WRONG_PASSWORD)
    with pytest.raises(PDFProtectedError):
        list_signature_fields(pdf_path, password=WRONG_PASSWORD)


def test_next_free_signature_field_name_considers_empty_and_signed_fields(
    tmp_path: Path,
) -> None:
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer)
    empty_one = _add_field_ref(writer, page_ref, page, _combined_field(page_ref, "Signature1"))
    signed_field = _combined_field(page_ref, "Signature2")
    signed_field[pdf_name("/V")] = writer.add_object(
        generic.DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Sig"),
                pdf_name("/ByteRange"): ArrayObject([NumberObject(0) for _ in range(4)]),
                pdf_name("/Contents"): generic.ByteStringObject(b"\x00"),
            }
        )
    )
    signed_ref = _add_field_ref(writer, page_ref, page, signed_field)
    custom_ref = _add_field_ref(writer, page_ref, page, _combined_field(page_ref, "CustomField"))
    pdf_path = tmp_path / "names.pdf"
    writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
        {pdf_name("/Fields"): ArrayObject([empty_one, signed_ref, custom_ref])}
    )
    with pdf_path.open("wb") as output:
        writer.write(output)

    with pdf_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        assert next_free_signature_field_name(reader) == "Signature3"
        assert next_free_signature_field_name(reader, base="Custom") == "Custom1"


def test_get_page_rotation_reads_effective_page_rotate(tmp_path: Path) -> None:
    writer = PdfFileWriter()
    _make_page(writer, rotation=0)
    _make_page(writer, rotation=270)
    pdf_path = tmp_path / "rotated.pdf"
    with pdf_path.open("wb") as output:
        writer.write(output)

    with pdf_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        assert get_page_rotation(reader, 0) == 0
        assert get_page_rotation(reader, 1) == 270
        assert get_page_rotation(reader, -1) == 270


def test_list_and_next_free_decode_byte_string_names_and_titles(
    tmp_path: Path,
) -> None:
    writer = PdfFileWriter()
    page_ref, page = _make_page(writer)
    field = _combined_field(page_ref, "placeholder")
    field[pdf_name("/T")] = generic.ByteStringObject(b"Signature1")
    field[pdf_name("/TU")] = generic.ByteStringObject("Título".encode())
    field_ref = _add_field_ref(writer, page_ref, page, field)
    pdf_path = tmp_path / "byte_strings.pdf"
    writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
        {pdf_name("/Fields"): ArrayObject([field_ref])}
    )
    with pdf_path.open("wb") as output:
        writer.write(output)

    listed = list_signature_fields(pdf_path)
    assert len(listed) == 1
    assert listed[0].name == "Signature1"
    assert listed[0].title == "Título"

    with pdf_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        assert next_free_signature_field_name(reader) == "Signature2"
