"""Shared helper to build small PDFs with AcroForm signature fields."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from pathlib import Path
from typing import Any

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.generic import ArrayObject, NumberObject, pdf_name, pdf_string
from pyhanko.pdf_utils.writer import PdfFileWriter


def create_pdf_with_fields(
    path: Path,
    fields: Iterable[Mapping[str, Any]] = (),
    *,
    pages: int = 1,
    user_password: str | None = None,
    owner_password: str | None = None,
    permissions: StandardPermissions | None = None,
) -> Path:
    """Write a minimal PDF with combined AcroForm signature widgets."""
    writer = PdfFileWriter()
    page_entries: list[tuple[generic.IndirectObject, generic.DictionaryObject]] = []
    for _ in range(max(1, int(pages))):
        page = generic.DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Page"),
                pdf_name("/MediaBox"): ArrayObject(
                    [NumberObject(value) for value in (0, 0, 612, 792)]
                ),
                pdf_name("/Resources"): generic.DictionaryObject(),
                pdf_name("/Annots"): ArrayObject(),
            }
        )
        page_ref = writer.insert_page(page)
        page_entries.append((page_ref, page))

    field_refs = ArrayObject()
    for spec in fields:
        name = str(spec["name"])
        page_index = int(spec.get("page", 0))
        page_ref, page = page_entries[page_index]
        rect = tuple(float(value) for value in spec.get("rect", (72, 72, 272, 132)))
        field = generic.DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Annot"),
                pdf_name("/Subtype"): pdf_name("/Widget"),
                pdf_name("/FT"): pdf_name("/Sig"),
                pdf_name("/T"): pdf_string(name),
                pdf_name("/Rect"): ArrayObject([NumberObject(value) for value in rect]),
                pdf_name("/P"): page_ref,
                pdf_name("/Ff"): NumberObject(1 if spec.get("readonly") else 0),
                pdf_name("/F"): NumberObject(4),
            }
        )
        title = spec.get("title")
        if title:
            field[pdf_name("/TU")] = pdf_string(str(title))
        if spec.get("signed"):
            field[pdf_name("/V")] = generic.DictionaryObject({})
        field_ref = writer.add_object(field)
        page[pdf_name("/Annots")].append(field_ref)
        field_refs.append(field_ref)

    if len(field_refs):
        writer.root[pdf_name("/AcroForm")] = generic.DictionaryObject(
            {
                pdf_name("/Fields"): field_refs,
                pdf_name("/SigFlags"): NumberObject(3),
            }
        )
    if user_password is not None:
        encrypt_kwargs: dict[str, Any] = {}
        if permissions is not None:
            encrypt_kwargs["perms"] = permissions
        writer.encrypt(
            owner_password if owner_password is not None else user_password,
            user_password,
            **encrypt_kwargs,
        )
    with Path(path).open("wb") as output:
        writer.write(output)
    return Path(path)
