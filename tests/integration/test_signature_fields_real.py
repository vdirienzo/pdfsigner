"""Real integration tests for signing existing AcroForm /Sig fields."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import fitz
import pytest
from PIL import Image, ImageDraw
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.content import RawContent
from pyhanko.pdf_utils.crypt import AuthStatus
from pyhanko.pdf_utils.crypt.permissions import StandardPermissions
from pyhanko.pdf_utils.form_tools import get_single_field_annot
from pyhanko.pdf_utils.generic import (
    ArrayObject,
    DictionaryObject,
    NumberObject,
    pdf_name,
    pdf_string,
)
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.layout import BoxConstraints
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign import signers as pyhanko_signers
from pyhanko.sign.fields import (
    FieldMDPAction,
    FieldMDPSpec,
    MDPPerm,
    SigFieldSpec,
    SigSeedSubFilter,
    SigSeedValFlags,
    SigSeedValueSpec,
)
from pyhanko.sign.validation import validate_pdf_signature
from pyhanko_certvalidator import ValidationContext

from pdfsigner.core.certificate.pkcs12_certificate import create_pkcs12_signer
from pdfsigner.core.pdf_analyzer.page_geometry import pdf_box_to_display_rect
from pdfsigner.core.pdf_security import authenticate_reader
from pdfsigner.core.signer.pdf_signer import PDFSigner, SignatureAppearance
from pdfsigner.core.signer.signature_field import SignatureFieldResult
from pdfsigner.core.signer.signature_fields import (
    get_signature_field_page_rotation,
    list_signature_fields,
)
from pdfsigner.core.signer.signing_pipeline import execute_signing
from tests.fixtures.test_certificates import create_basic_pkcs12

OWNER_PASSWORD = "owner-secret"  # noqa: S105
USER_PASSWORD = "user-secret"  # noqa: S105
WRONG_PASSWORD = "wrong-password"  # noqa: S105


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
    }
    values.update(overrides)
    return SimpleNamespace(**values)


@pytest.fixture(autouse=True)
def _patch_settings(monkeypatch):
    settings = _settings()
    monkeypatch.setattr(
        "pdfsigner.core.signer.pdf_signer.get_settings",
        lambda: settings,
    )
    monkeypatch.setattr(
        "pdfsigner.core.signer.stamp_builder.get_settings",
        lambda: settings,
    )
    monkeypatch.setattr(PDFSigner, "_log_signing_success", lambda self, *a, **k: None)
    monkeypatch.setattr(PDFSigner, "_log_signing_failure", lambda self, *a, **k: None)
    return settings


@pytest.fixture(scope="module")
def p12_signer(tmp_path_factory):
    directory = tmp_path_factory.mktemp("signature_fields_signer")
    path, password = create_basic_pkcs12(directory / "signer.p12")
    return create_pkcs12_signer(path, password)


class FormPdfBuilder:
    """Build test PDFs with AcroForm signature fields."""

    def __init__(self) -> None:
        self.writer = PdfFileWriter()
        self._pages: list[tuple[generic.IndirectObject, DictionaryObject]] = []
        self._fields = ArrayObject()

    def add_page(
        self,
        *,
        width: float = 612,
        height: float = 792,
        rotation: int = 0,
        cropbox: tuple[float, float, float, float] | None = None,
    ) -> int:
        page = DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Page"),
                pdf_name("/MediaBox"): ArrayObject(
                    [NumberObject(value) for value in (0, 0, width, height)]
                ),
                pdf_name("/Resources"): DictionaryObject(),
                pdf_name("/Annots"): ArrayObject(),
            }
        )
        if rotation:
            page[pdf_name("/Rotate")] = NumberObject(rotation)
        if cropbox is not None:
            page[pdf_name("/CropBox")] = ArrayObject([NumberObject(value) for value in cropbox])
        page_ref = self.writer.insert_page(page)
        self._pages.append((page_ref, page))
        return len(self._pages) - 1

    def _apply_field_properties(
        self,
        field: DictionaryObject,
        *,
        title: str | None,
        readonly: bool,
        seed,
        lock,
    ) -> None:
        if title is not None:
            field[pdf_name("/TU")] = pdf_string(title)
        if readonly:
            field[pdf_name("/Ff")] = NumberObject(1)
        if seed is not None:
            seed_obj = seed.as_pdf_object() if hasattr(seed, "as_pdf_object") else seed
            field[pdf_name("/SV")] = self.writer.add_object(seed_obj)
        if lock is not None:
            lock_obj = lock.as_sig_field_lock() if hasattr(lock, "as_sig_field_lock") else lock
            field[pdf_name("/Lock")] = self.writer.add_object(lock_obj)

    @staticmethod
    def _ap_object(width: float, height: float, color: tuple[float, float, float]):
        red, green, blue = color
        data = f"{red} {green} {blue} rg 0 0 {width} {height} re f".encode()
        return RawContent(
            data,
            box=BoxConstraints(width=width, height=height),
        ).as_form_xobject()

    def add_field(
        self,
        name: str,
        *,
        page_index: int = 0,
        rect: tuple[float, float, float, float] = (100, 100, 300, 150),
        title: str | None = None,
        readonly: bool = False,
        seed=None,
        lock=None,
        ap_color: tuple[float, float, float] | None = None,
    ) -> tuple[generic.IndirectObject, DictionaryObject]:
        page_ref, page = self._pages[page_index]
        field = DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Annot"),
                pdf_name("/Subtype"): pdf_name("/Widget"),
                pdf_name("/FT"): pdf_name("/Sig"),
                pdf_name("/T"): pdf_string(name),
                pdf_name("/Rect"): ArrayObject([NumberObject(value) for value in rect]),
                pdf_name("/P"): page_ref,
                pdf_name("/Ff"): NumberObject(0),
                pdf_name("/F"): NumberObject(4),
            }
        )
        self._apply_field_properties(
            field,
            title=title,
            readonly=readonly,
            seed=seed,
            lock=lock,
        )
        if ap_color is not None:
            width = abs(rect[2] - rect[0])
            height = abs(rect[3] - rect[1])
            ap_stream = self._ap_object(width, height, ap_color)
            field[pdf_name("/AP")] = DictionaryObject(
                {pdf_name("/N"): self.writer.add_object(ap_stream)}
            )
        field_ref = self.writer.add_object(field)
        page[pdf_name("/Annots")].append(field_ref)
        self._fields.append(field_ref)
        return field_ref, field

    def add_separate_widget_field(
        self,
        name: str,
        *,
        page_index: int = 0,
        rect: tuple[float, float, float, float] = (100, 100, 300, 150),
        title: str | None = None,
        ap_color: tuple[float, float, float] | None = None,
    ) -> generic.IndirectObject:
        page_ref, page = self._pages[page_index]
        field = DictionaryObject(
            {
                pdf_name("/FT"): pdf_name("/Sig"),
                pdf_name("/T"): pdf_string(name),
                pdf_name("/Ff"): NumberObject(0),
            }
        )
        if title is not None:
            field[pdf_name("/TU")] = pdf_string(title)
        field_ref = self.writer.add_object(field)
        widget = DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Annot"),
                pdf_name("/Subtype"): pdf_name("/Widget"),
                pdf_name("/Rect"): ArrayObject([NumberObject(value) for value in rect]),
                pdf_name("/P"): page_ref,
                pdf_name("/F"): NumberObject(4),
                pdf_name("/Parent"): field_ref,
            }
        )
        if ap_color is not None:
            width = abs(rect[2] - rect[0])
            height = abs(rect[3] - rect[1])
            widget[pdf_name("/AP")] = DictionaryObject(
                {pdf_name("/N"): self.writer.add_object(self._ap_object(width, height, ap_color))}
            )
        widget_ref = self.writer.add_object(widget)
        field[pdf_name("/Kids")] = ArrayObject([widget_ref])
        page[pdf_name("/Annots")].append(widget_ref)
        self._fields.append(field_ref)
        return field_ref

    def add_hierarchical_field(
        self,
        parent_name: str,
        child_name: str,
        *,
        page_index: int = 0,
        rect: tuple[float, float, float, float] = (100, 100, 300, 150),
        title: str | None = None,
        parent_readonly: bool = False,
    ) -> tuple[generic.IndirectObject, DictionaryObject]:
        page_ref, page = self._pages[page_index]
        parent = DictionaryObject(
            {
                pdf_name("/T"): pdf_string(parent_name),
                pdf_name("/Ff"): NumberObject(1 if parent_readonly else 0),
            }
        )
        if title is not None:
            parent[pdf_name("/TU")] = pdf_string(title)
        parent_ref = self.writer.add_object(parent)
        child = DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/Annot"),
                pdf_name("/Subtype"): pdf_name("/Widget"),
                pdf_name("/FT"): pdf_name("/Sig"),
                pdf_name("/T"): pdf_string(child_name),
                pdf_name("/Rect"): ArrayObject([NumberObject(value) for value in rect]),
                pdf_name("/P"): page_ref,
                pdf_name("/F"): NumberObject(4),
                pdf_name("/Parent"): parent_ref,
            }
        )
        child_ref = self.writer.add_object(child)
        parent[pdf_name("/Kids")] = ArrayObject([child_ref])
        page[pdf_name("/Annots")].append(child_ref)
        self._fields.append(parent_ref)
        return parent_ref, child

    def add_multi_widget_field(
        self,
        name: str,
        *,
        page_index: int = 0,
        rects: list[tuple[float, float, float, float]] | None = None,
    ) -> generic.IndirectObject:
        page_ref, page = self._pages[page_index]
        field = DictionaryObject(
            {
                pdf_name("/FT"): pdf_name("/Sig"),
                pdf_name("/T"): pdf_string(name),
            }
        )
        field_ref = self.writer.add_object(field)
        widgets = []
        for rect in rects or [(100, 100, 200, 150), (300, 100, 400, 150)]:
            widget = DictionaryObject(
                {
                    pdf_name("/Type"): pdf_name("/Annot"),
                    pdf_name("/Subtype"): pdf_name("/Widget"),
                    pdf_name("/Rect"): ArrayObject([NumberObject(value) for value in rect]),
                    pdf_name("/P"): page_ref,
                    pdf_name("/F"): NumberObject(4),
                    pdf_name("/Parent"): field_ref,
                }
            )
            widget_ref = self.writer.add_object(widget)
            widgets.append(widget_ref)
            page[pdf_name("/Annots")].append(widget_ref)
        field[pdf_name("/Kids")] = ArrayObject(widgets)
        self._fields.append(field_ref)
        return field_ref

    def _register_form(self) -> None:
        if len(self._fields):
            self.writer.root[pdf_name("/AcroForm")] = DictionaryObject(
                {
                    pdf_name("/Fields"): self._fields,
                    pdf_name("/SigFlags"): NumberObject(3),
                }
            )

    def write(self, path: Path) -> Path:
        self._register_form()
        with path.open("wb") as output:
            self.writer.write(output)
        return path

    def write_encrypted(
        self,
        path: Path,
        *,
        owner_password: str = OWNER_PASSWORD,
        user_password: str = USER_PASSWORD,
        permissions: StandardPermissions = StandardPermissions.allow_everything(),
    ) -> Path:
        self._register_form()
        self.writer.encrypt(owner_password, user_password, perms=permissions)
        with path.open("wb") as output:
            self.writer.write(output)
        return path


def _field_state(
    path: Path,
    name: str,
    password: str | None = None,
) -> dict:
    with path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        authenticate_reader(reader, password)
        from pyhanko.sign.fields import enumerate_sig_fields

        for fq_name, value, field_ref in enumerate_sig_fields(reader):
            if fq_name != name:
                continue
            field = field_ref.get_object()
            annot = get_single_field_annot(field)
            rect = tuple(float(item) for item in annot["/Rect"])
            ap_data = None
            has_ap = False
            try:
                ap = annot["/AP"]
                has_ap = True
                normal = ap["/N"]
                ap_data = bytes(normal.data)
            except (KeyError, AttributeError):
                pass
            return {
                "rect": rect,
                "is_signed": value is not None,
                "ap_data": ap_data,
                "has_ap": has_ap,
                "title": field.get("/TU"),
                "annot_child": annot is not field,
            }
    raise AssertionError(f"Field {name!r} not found in {path}")


def _validate_signatures(path: Path, signer, password: str | None = None):
    with path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        authenticate_reader(reader, password)
        signatures = list(reader.embedded_regular_signatures)
        context = ValidationContext(trust_roots=[signer.signing_cert])
        return [
            validate_pdf_signature(
                signature,
                signer_validation_context=context,
            )
            for signature in signatures
        ]


def _auth_flags(path: Path, password: str):
    with path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        auth = reader.decrypt(password)
        return auth.status, auth.permission_flags


def _quadrant_image(width: int = 200, height: int = 100) -> Image.Image:
    image = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(image)
    half_w = width // 2
    half_h = height // 2
    draw.rectangle((0, 0, half_w - 1, half_h - 1), fill=(255, 0, 0))
    draw.rectangle((half_w, 0, width - 1, half_h - 1), fill=(0, 255, 0))
    draw.rectangle((0, half_h, half_w - 1, height - 1), fill=(0, 0, 255))
    draw.rectangle((half_w, half_h, width - 1, height - 1), fill=(255, 255, 0))
    return image


def _solid_image(width: int = 100, height: int = 50, color=(0, 255, 0)) -> Image.Image:
    return Image.new("RGB", (width, height), color)


def _assert_no_temp_files(directory: Path) -> None:
    assert not list(directory.glob(".*.tmp.*"))


def _render_image(path: Path) -> Image.Image:
    with fitz.open(str(path)) as document:
        pixmap = document[0].get_pixmap()
        return Image.frombytes("RGB", (pixmap.width, pixmap.height), pixmap.samples)


def _non_white_bbox(image: Image.Image, threshold: int = 250) -> tuple[int, int, int, int]:
    pixels = image.load()
    xs: list[int] = []
    ys: list[int] = []
    for y in range(image.height):
        for x in range(image.width):
            if min(pixels[x, y]) < threshold:
                xs.append(x)
                ys.append(y)
    assert xs and ys, "Expected rendered appearance pixels"
    return (min(xs), min(ys), max(xs) + 1, max(ys) + 1)


def _assert_color(actual: tuple[int, int, int], expected: tuple[int, int, int]) -> None:
    assert all(abs(a - e) <= 80 for a, e in zip(actual, expected, strict=True)), (actual, expected)


def test_list_signature_fields_real_pdf_pages_titles_and_rotation(tmp_path: Path) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_page(rotation=90, cropbox=(50, 100, 350, 500), width=400, height=600)
    builder.add_field(
        "Visible",
        page_index=0,
        rect=(100, 120, 300, 200),
        title="Visible title",
    )
    builder.add_field(
        "Invisible",
        page_index=1,
        rect=(0, 0, 0, 0),
    )
    pdf_path = builder.write(tmp_path / "fields.pdf")

    listed = list_signature_fields(pdf_path)

    by_name = {item.name: item for item in listed}
    assert set(by_name) == {"Visible", "Invisible"}
    assert by_name["Visible"].title == "Visible title"
    assert by_name["Visible"].page_index == 0
    assert by_name["Visible"].rect == (100.0, 120.0, 300.0, 200.0)
    assert by_name["Visible"].rejection_reason is None
    assert by_name["Invisible"].title is None
    assert by_name["Invisible"].page_index == 1
    assert by_name["Invisible"].rect == (0.0, 0.0, 0.0, 0.0)
    assert by_name["Invisible"].rejection_reason is None

    with pdf_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        assert get_signature_field_page_rotation(reader, "Visible") == 0
        assert get_signature_field_page_rotation(reader, "Invisible") == 90


def test_sign_existing_field_preserves_rect_and_existing_ap_bytes(
    tmp_path: Path, p12_signer
) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field(
        "Sig1",
        rect=(100, 150, 300, 220),
        title="Approval",
        ap_color=(0, 0, 1),
    )
    input_path = builder.write(tmp_path / "existing.pdf")
    output_path = tmp_path / "signed.pdf"
    original = input_path.read_bytes()
    before = _field_state(input_path, "Sig1")
    assert before["has_ap"] is True

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        field_name="Sig1",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert result.output_path == output_path
    assert input_path.read_bytes() == original
    assert output_path.read_bytes().startswith(original)
    after = _field_state(output_path, "Sig1")
    assert after["rect"] == before["rect"]
    assert after["is_signed"] is True
    assert after["has_ap"] is True
    assert after["ap_data"] == before["ap_data"]
    listed = list_signature_fields(output_path)
    assert [item.name for item in listed] == ["Sig1"]
    assert listed[0].is_signed is True
    assert listed[0].rejection_reason is not None
    assert "signed" in listed[0].rejection_reason.lower()
    statuses = _validate_signatures(output_path, p12_signer)
    assert len(statuses) == 1
    assert statuses[0].intact is True
    assert statuses[0].valid is True
    with output_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        signature = list(reader.embedded_regular_signatures)[0]
        assert signature.md_algorithm == "sha256"
        assert str(signature.sig_object["/SubFilter"]) == "/ETSI.CAdES.detached"
    _assert_no_temp_files(tmp_path)


def test_sign_existing_field_replaces_appearance_with_template(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field(
        "Sig1",
        rect=(100, 150, 300, 220),
        ap_color=(0, 0, 1),
    )
    input_path = builder.write(tmp_path / "existing.pdf")
    output_path = tmp_path / "replaced.pdf"
    before = _field_state(input_path, "Sig1")
    monkeypatch.setattr(
        "pdfsigner.core.signer.stamp_builder.render_template_stamp_image",
        lambda *args, **kwargs: _solid_image(200, 70, (0, 255, 0)),
    )

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        field_name="Sig1",
        appearance=SignatureAppearance(replace_field_appearance=True),
        template_override="default",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert input_path.read_bytes() == output_path.read_bytes()[: len(input_path.read_bytes())]
    after = _field_state(output_path, "Sig1")
    assert after["rect"] == (100.0, 150.0, 300.0, 220.0)
    assert after["is_signed"] is True
    assert after["has_ap"] is True
    assert after["ap_data"] != before["ap_data"]
    assert _validate_signatures(output_path, p12_signer)[0].valid is True

    with fitz.open(str(output_path)) as document:
        expected = pdf_box_to_display_rect(document[0], (100, 150, 300, 220))
    image = _render_image(output_path)
    ex0, ey0, ex1, ey1 = expected
    center = image.getpixel((int((ex0 + ex1) / 2), int((ey0 + ey1) / 2)))
    _assert_color(center, (0, 255, 0))


def test_sign_existing_field_with_separate_widget_preserves_and_replaces_ap(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_separate_widget_field(
        "Separate",
        rect=(100, 150, 300, 220),
        title="Separate title",
        ap_color=(0, 0, 1),
    )
    input_path = builder.write(tmp_path / "separate.pdf")
    before = _field_state(input_path, "Separate")
    assert before["annot_child"] is True

    preserved_path = tmp_path / "preserved.pdf"
    preserved = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=preserved_path,
        field_name="Separate",
        embed_ltv=False,
    )
    assert preserved.success is True, preserved.error
    after_preserved = _field_state(preserved_path, "Separate")
    assert after_preserved["ap_data"] == before["ap_data"]
    assert _validate_signatures(preserved_path, p12_signer)[0].valid is True

    monkeypatch.setattr(
        "pdfsigner.core.signer.stamp_builder.render_template_stamp_image",
        lambda *args, **kwargs: _solid_image(200, 70, (0, 255, 0)),
    )
    replaced_path = tmp_path / "replaced.pdf"
    replaced = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=replaced_path,
        field_name="Separate",
        appearance=SignatureAppearance(replace_field_appearance=True),
        template_override="default",
        embed_ltv=False,
    )
    assert replaced.success is True, replaced.error
    after_replaced = _field_state(replaced_path, "Separate")
    assert after_replaced["ap_data"] != before["ap_data"]
    assert _validate_signatures(replaced_path, p12_signer)[0].valid is True


def test_sign_invisible_existing_field_creates_no_ap(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Invisible", rect=(0, 0, 0, 0))
    input_path = builder.write(tmp_path / "invisible.pdf")
    before = _field_state(input_path, "Invisible")
    assert before["has_ap"] is False

    for index, appearance in enumerate(
        (SignatureAppearance(), SignatureAppearance(replace_field_appearance=True))
    ):
        output_path = tmp_path / f"signed_{index}.pdf"
        result = PDFSigner(signer=p12_signer).sign_pdf(
            input_path,
            output_path=output_path,
            field_name="Invisible",
            appearance=appearance,
            embed_ltv=False,
        )
        assert result.success is True, result.error
        after = _field_state(output_path, "Invisible")
        assert after["is_signed"] is True
        assert after["rect"] == (0.0, 0.0, 0.0, 0.0)
        assert after["has_ap"] is False
        assert _validate_signatures(output_path, p12_signer)[0].valid is True


def test_sign_existing_field_does_not_add_a_second_field(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Sig1", rect=(100, 100, 300, 150))
    builder.add_field("Sig2", rect=(100, 200, 300, 250))
    input_path = builder.write(tmp_path / "two_fields.pdf")

    output_path = tmp_path / "signed.pdf"
    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        field_name="Sig1",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    listed = list_signature_fields(output_path)
    assert [item.name for item in listed] == ["Sig1", "Sig2"]
    assert listed[0].is_signed is True
    assert listed[1].is_signed is False
    with output_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        signature_fields = [sig.field_name for sig in reader.embedded_regular_signatures]
    assert signature_fields == ["Sig1"]


def test_sign_hierarchical_existing_field(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_hierarchical_field(
        "Parent",
        "Sig1",
        rect=(60, 80, 240, 160),
        title="Parent title",
    )
    input_path = builder.write(tmp_path / "hierarchical.pdf")
    listed = list_signature_fields(input_path)
    assert len(listed) == 1
    assert listed[0].name == "Parent.Sig1"
    assert listed[0].title == "Parent title"
    assert listed[0].rejection_reason is None

    output_path = tmp_path / "signed.pdf"
    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        field_name="Parent.Sig1",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert input_path.read_bytes() == output_path.read_bytes()[: len(input_path.read_bytes())]
    listed_out = list_signature_fields(output_path)
    assert [item.name for item in listed_out] == ["Parent.Sig1"]
    assert listed_out[0].is_signed is True
    assert listed_out[0].title == "Parent title"
    assert listed_out[0].rect == (60.0, 80.0, 240.0, 160.0)
    with output_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        names = [sig.field_name for sig in reader.embedded_regular_signatures]
    assert names == ["Parent.Sig1"]
    assert _validate_signatures(output_path, p12_signer)[0].valid is True


def test_sign_missing_field_fails_without_output_or_fallback(
    tmp_path: Path, p12_signer, monkeypatch
) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Sig1")
    input_path = builder.write(tmp_path / "missing.pdf")
    original = input_path.read_bytes()

    def forbidden(*args, **kwargs):
        raise AssertionError("Existing-field mode must not create or preprocess fields")

    monkeypatch.setattr(
        "pdfsigner.core.signer.signature_field.create_signature_field_with_stamps",
        forbidden,
    )
    monkeypatch.setattr(PDFSigner, "_preprocess_pdf_with_stamps", forbidden)

    output_path = tmp_path / "missing_out.pdf"
    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        field_name="Missing",
        embed_ltv=False,
    )

    assert result.success is False
    assert result.output_path is None
    assert "not found" in (result.error or "").lower()
    assert not output_path.exists()
    assert not (tmp_path / "missing_signed.pdf").exists()
    assert input_path.read_bytes() == original
    _assert_no_temp_files(tmp_path)


def test_sign_filled_readonly_and_multi_widget_fields_rejected(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Sig1")
    filled_input = builder.write(tmp_path / "filled.pdf")
    first_output = tmp_path / "first.pdf"
    first = PDFSigner(signer=p12_signer).sign_pdf(
        filled_input,
        output_path=first_output,
        field_name="Sig1",
        embed_ltv=False,
    )
    assert first.success is True, first.error
    first_bytes = first_output.read_bytes()

    again_output = tmp_path / "again.pdf"
    again = PDFSigner(signer=p12_signer).sign_pdf(
        first_output,
        output_path=again_output,
        field_name="Sig1",
        embed_ltv=False,
    )
    assert again.success is False
    assert again.output_path is None
    assert "signed" in (again.error or "").lower()
    assert not again_output.exists()
    assert first_output.read_bytes() == first_bytes

    readonly_builder = FormPdfBuilder()
    readonly_builder.add_page()
    readonly_builder.add_field("ReadOnly", readonly=True)
    readonly_input = readonly_builder.write(tmp_path / "readonly.pdf")
    readonly_out = tmp_path / "readonly_out.pdf"
    readonly_result = PDFSigner(signer=p12_signer).sign_pdf(
        readonly_input,
        output_path=readonly_out,
        field_name="ReadOnly",
        embed_ltv=False,
    )
    assert readonly_result.success is False
    assert readonly_result.output_path is None
    assert "read-only" in (readonly_result.error or "").lower()
    assert not readonly_out.exists()

    multi_builder = FormPdfBuilder()
    multi_builder.add_page()
    multi_builder.add_multi_widget_field("Multi")
    multi_input = multi_builder.write(tmp_path / "multi.pdf")
    multi_listed = list_signature_fields(multi_input)
    assert len(multi_listed) == 1
    assert "multiple widgets" in (multi_listed[0].rejection_reason or "").lower()
    multi_out = tmp_path / "multi_out.pdf"
    multi_result = PDFSigner(signer=p12_signer).sign_pdf(
        multi_input,
        output_path=multi_out,
        field_name="Multi",
        embed_ltv=False,
    )
    assert multi_result.success is False
    assert multi_result.output_path is None
    assert "multiple widgets" in (multi_result.error or "").lower()
    assert not multi_out.exists()
    _assert_no_temp_files(tmp_path)


def test_fieldmdp_lock_after_signing_blocks_locked_field_only(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field(
        "Locking",
        rect=(100, 100, 300, 150),
        lock=FieldMDPSpec(FieldMDPAction.INCLUDE, ["Next"]),
    )
    builder.add_field("Next", rect=(100, 200, 300, 250))
    builder.add_field("Free", rect=(100, 300, 300, 350))
    input_path = builder.write(tmp_path / "field_lock.pdf")

    listed = list_signature_fields(input_path)
    assert {item.name: item.lock_after_signing for item in listed}["Locking"] is True

    locked_path = tmp_path / "locked.pdf"
    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=locked_path,
        field_name="Locking",
        embed_ltv=False,
    )
    assert result.success is True, result.error
    after = {item.name: item for item in list_signature_fields(locked_path)}
    assert after["Locking"].is_signed is True
    assert after["Next"].is_locked is True
    assert "locked" in (after["Next"].rejection_reason or "").lower()
    assert after["Free"].is_locked is False
    assert after["Free"].rejection_reason is None

    blocked_out = tmp_path / "blocked.pdf"
    blocked = PDFSigner(signer=p12_signer).sign_pdf(
        locked_path,
        output_path=blocked_out,
        field_name="Next",
        embed_ltv=False,
    )
    assert blocked.success is False
    assert blocked.output_path is None
    assert "locked" in (blocked.error or "").lower()
    assert not blocked_out.exists()

    free_out = tmp_path / "free.pdf"
    free = PDFSigner(signer=p12_signer).sign_pdf(
        locked_path,
        output_path=free_out,
        field_name="Free",
        embed_ltv=False,
    )
    assert free.success is True, free.error
    statuses = _validate_signatures(free_out, p12_signer)
    assert len(statuses) == 2
    assert all(status.intact and status.valid for status in statuses)


def test_docmdp_no_changes_locks_remaining_fields(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Cert", rect=(100, 100, 300, 150))
    builder.add_field("Other", rect=(100, 200, 300, 250))
    input_path = builder.write(tmp_path / "cert_input.pdf")

    signed_path = tmp_path / "certified.pdf"
    with (
        input_path.open("rb") as source,
        signed_path.open("wb") as target,
    ):
        writer = IncrementalPdfFileWriter(source, strict=False)
        metadata = pyhanko_signers.PdfSignatureMetadata(
            field_name="Cert",
            md_algorithm="sha256",
            subfilter=SigSeedSubFilter.PADES,
            certify=True,
            docmdp_permissions=MDPPerm.NO_CHANGES,
        )
        pyhanko_signers.PdfSigner(metadata, signer=p12_signer).sign_pdf(
            writer,
            existing_fields_only=True,
            output=target,
        )

    listed = {item.name: item for item in list_signature_fields(signed_path)}
    assert listed["Cert"].is_signed is True
    assert listed["Other"].is_locked is True
    assert "locked" in (listed["Other"].rejection_reason or "").lower()

    output_path = tmp_path / "other_signed.pdf"
    original = signed_path.read_bytes()
    result = PDFSigner(signer=p12_signer).sign_pdf(
        signed_path,
        output_path=output_path,
        field_name="Other",
        embed_ltv=False,
    )
    assert result.success is False
    assert result.output_path is None
    assert "locked" in (result.error or "").lower()
    assert not output_path.exists()
    assert signed_path.read_bytes() == original


def test_seed_subfilter_and_sha512_are_respected(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field(
        "Seeded",
        seed=SigSeedValueSpec(
            flags=SigSeedValFlags.SUBFILTER | SigSeedValFlags.DIGEST_METHOD,
            subfilters=[SigSeedSubFilter.ADOBE_PKCS7_DETACHED],
            digest_methods=["sha512"],
        ),
    )
    input_path = builder.write(tmp_path / "seeded.pdf")
    listed = list_signature_fields(input_path)
    assert listed[0].seed_subfilters == ("/adbe.pkcs7.detached",)
    assert listed[0].seed_digests == ("sha512",)
    assert listed[0].rejection_reason is None

    output_path = tmp_path / "seeded_out.pdf"
    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        field_name="Seeded",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    with output_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        signatures = list(reader.embedded_regular_signatures)
        assert len(signatures) == 1
        assert signatures[0].md_algorithm == "sha512"
        assert str(signatures[0].sig_object["/SubFilter"]) == "/adbe.pkcs7.detached"
    assert _validate_signatures(output_path, p12_signer)[0].valid is True


def test_seed_conflicts_fail_clear_without_output(tmp_path: Path, p12_signer) -> None:
    timestamp_builder = FormPdfBuilder()
    timestamp_builder.add_page()
    timestamp_builder.add_field(
        "Timestamped",
        seed=SigSeedValueSpec(
            timestamp_server_url="https://tsa.invalid.example",
            timestamp_required=True,
        ),
    )
    timestamp_input = timestamp_builder.write(tmp_path / "timestamp_seed.pdf")
    listed = list_signature_fields(timestamp_input)
    assert listed[0].seed_requires_timestamp is True
    timestamp_out = tmp_path / "timestamp_out.pdf"
    timestamp_result = PDFSigner(signer=p12_signer).sign_pdf(
        timestamp_input,
        output_path=timestamp_out,
        field_name="Timestamped",
        embed_ltv=False,
    )
    assert timestamp_result.success is False
    assert timestamp_result.output_path is None
    assert "timestamp" in (timestamp_result.error or "").lower()
    assert not timestamp_out.exists()

    subfilter_builder = FormPdfBuilder()
    subfilter_builder.add_page()
    subfilter_builder.add_field(
        "BadSubfilter",
        seed=DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/SV"),
                pdf_name("/Ff"): NumberObject(SigSeedValFlags.SUBFILTER.value),
                pdf_name("/SubFilter"): ArrayObject([pdf_name("/adbe.pkcs7.sha1")]),
            }
        ),
    )
    subfilter_input = subfilter_builder.write(tmp_path / "bad_subfilter.pdf")
    subfilter_out = tmp_path / "bad_subfilter_out.pdf"
    subfilter_result = PDFSigner(signer=p12_signer).sign_pdf(
        subfilter_input,
        output_path=subfilter_out,
        field_name="BadSubfilter",
        embed_ltv=False,
    )
    assert subfilter_result.success is False
    assert subfilter_result.output_path is None
    assert "subfilter" in (subfilter_result.error or "").lower()
    assert not subfilter_out.exists()

    digest_builder = FormPdfBuilder()
    digest_builder.add_page()
    digest_builder.add_field(
        "BadDigest",
        seed=DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/SV"),
                pdf_name("/Ff"): NumberObject(SigSeedValFlags.DIGEST_METHOD.value),
                pdf_name("/DigestMethod"): ArrayObject([pdf_string("sha1")]),
            }
        ),
    )
    digest_input = digest_builder.write(tmp_path / "bad_digest.pdf")
    digest_out = tmp_path / "bad_digest_out.pdf"
    digest_result = PDFSigner(signer=p12_signer).sign_pdf(
        digest_input,
        output_path=digest_out,
        field_name="BadDigest",
        embed_ltv=False,
    )
    assert digest_result.success is False
    assert digest_result.output_path is None
    assert "digest" in (digest_result.error or "").lower()
    assert not digest_out.exists()
    _assert_no_temp_files(tmp_path)


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_existing_field_appearance_template_respects_rotation_and_cropbox(
    tmp_path: Path, p12_signer, monkeypatch, rotation: int
) -> None:
    builder = FormPdfBuilder()
    builder.add_page(
        width=400,
        height=600,
        rotation=rotation,
        cropbox=(50, 100, 350, 500),
    )
    builder.add_field("Sig1", rect=(100, 150, 300, 250))
    input_path = builder.write(tmp_path / f"rotated_{rotation}.pdf")
    output_path = tmp_path / f"rotated_{rotation}_out.pdf"
    monkeypatch.setattr(
        "pdfsigner.core.signer.stamp_builder.render_template_stamp_image",
        lambda *args, **kwargs: _quadrant_image(),
    )

    with fitz.open(str(input_path)) as document:
        expected = pdf_box_to_display_rect(document[0], (100, 150, 300, 250))

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        field_name="Sig1",
        appearance=SignatureAppearance(replace_field_appearance=True),
        template_override="default",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    with output_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        assert get_signature_field_page_rotation(reader, "Sig1") == rotation
    assert _field_state(output_path, "Sig1")["rect"] == (100.0, 150.0, 300.0, 250.0)

    with fitz.open(str(output_path)) as document:
        assert document[0].rotation == rotation
        assert tuple(document[0].cropbox) == (50.0, 100.0, 350.0, 500.0)
    image = _render_image(output_path)
    bbox = _non_white_bbox(image)
    assert bbox == pytest.approx(expected, abs=3.0)
    ex0, ey0, ex1, ey1 = expected
    mid_x = (ex0 + ex1) / 2.0
    mid_y = (ey0 + ey1) / 2.0
    _assert_color(
        image.getpixel((int((ex0 + mid_x) / 2), int((ey0 + mid_y) / 2))),
        (255, 0, 0),
    )
    _assert_color(
        image.getpixel((int((mid_x + ex1) / 2), int((ey0 + mid_y) / 2))),
        (0, 255, 0),
    )
    _assert_color(
        image.getpixel((int((ex0 + mid_x) / 2), int((mid_y + ey1) / 2))),
        (0, 0, 255),
    )
    _assert_color(
        image.getpixel((int((mid_x + ex1) / 2), int((mid_y + ey1) / 2))),
        (255, 255, 0),
    )


def test_second_signature_preserves_first(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Sig1", rect=(100, 100, 300, 150), ap_color=(0, 0, 1))
    builder.add_field("Sig2", rect=(100, 200, 300, 250), ap_color=(1, 0, 0))
    input_path = builder.write(tmp_path / "two.pdf")
    original = input_path.read_bytes()
    ap1 = _field_state(input_path, "Sig1")["ap_data"]
    ap2 = _field_state(input_path, "Sig2")["ap_data"]

    first_output = tmp_path / "first.pdf"
    first = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=first_output,
        field_name="Sig1",
        embed_ltv=False,
    )
    assert first.success is True, first.error
    first_bytes = first_output.read_bytes()

    second_output = tmp_path / "second.pdf"
    second = PDFSigner(signer=p12_signer).sign_pdf(
        first_output,
        output_path=second_output,
        field_name="Sig2",
        embed_ltv=False,
    )

    assert second.success is True, second.error
    assert input_path.read_bytes() == original
    assert first_output.read_bytes() == first_bytes
    assert second_output.read_bytes().startswith(first_bytes)
    with second_output.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        names = [sig.field_name for sig in reader.embedded_regular_signatures]
    assert names == ["Sig1", "Sig2"]
    statuses = _validate_signatures(second_output, p12_signer)
    assert len(statuses) == 2
    assert all(status.intact and status.valid for status in statuses)
    assert [item.name for item in list_signature_fields(second_output)] == [
        "Sig1",
        "Sig2",
    ]
    assert _field_state(second_output, "Sig1")["ap_data"] == ap1
    assert _field_state(second_output, "Sig2")["ap_data"] == ap2


def test_new_signature_field_name_skips_signed_and_empty_fields(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Signature1", rect=(100, 100, 300, 150))
    builder.add_field("Signature2", rect=(100, 200, 300, 250))
    input_path = builder.write(tmp_path / "names.pdf")

    first_output = tmp_path / "first.pdf"
    first = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=first_output,
        field_name="Signature1",
        embed_ltv=False,
    )
    assert first.success is True, first.error
    first_bytes = first_output.read_bytes()

    second_output = tmp_path / "second.pdf"
    second = PDFSigner(signer=p12_signer).sign_pdf(
        first_output,
        output_path=second_output,
        embed_ltv=False,
    )

    assert second.success is True, second.error
    assert second_output.read_bytes().startswith(first_bytes)
    listed = {item.name: item for item in list_signature_fields(second_output)}
    assert set(listed) == {"Signature1", "Signature2", "Signature3"}
    assert listed["Signature1"].is_signed is True
    assert listed["Signature2"].is_signed is False
    assert listed["Signature2"].rejection_reason is None
    assert listed["Signature3"].is_signed is True
    with second_output.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        names = [sig.field_name for sig in reader.embedded_regular_signatures]
    assert names == ["Signature1", "Signature3"]
    statuses = _validate_signatures(second_output, p12_signer)
    assert len(statuses) == 2
    assert all(status.intact and status.valid for status in statuses)


def test_new_field_name_collision_retries_with_next_free_name(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Signature1", rect=(100, 100, 300, 150))
    input_path = builder.write(tmp_path / "collision.pdf")
    original = input_path.read_bytes()
    output_path = tmp_path / "collision_out.pdf"
    colliding_spec = SigFieldSpec(
        sig_field_name="Signature1",
        on_page=0,
        box=(200, 200, 300, 250),
    )
    field_result = SignatureFieldResult(
        field_spec=colliding_spec,
        visual_stamps=[],
    )

    execute_signing(
        input_path,
        output_path,
        input_path,
        field_result,
        p12_signer,
        None,
        SignatureAppearance(visible=False),
        "Test Signer",
        "Test Org",
        0,
        None,
    )

    assert input_path.read_bytes() == original
    assert output_path.exists()
    listed = {item.name: item for item in list_signature_fields(output_path)}
    assert set(listed) == {"Signature1", "Signature2"}
    assert listed["Signature1"].is_signed is False
    assert listed["Signature2"].is_signed is True
    with output_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        names = [sig.field_name for sig in reader.embedded_regular_signatures]
    assert names == ["Signature2"]
    assert _validate_signatures(output_path, p12_signer)[0].valid is True


def test_existing_field_on_encrypted_pdf_works_and_stays_encrypted(
    tmp_path: Path, p12_signer
) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Sig1", rect=(100, 150, 300, 220), ap_color=(0, 0, 1))
    input_path = builder.write_encrypted(tmp_path / "encrypted.pdf")
    original = input_path.read_bytes()
    before = _field_state(input_path, "Sig1", password=USER_PASSWORD)
    input_flags = _auth_flags(input_path, USER_PASSWORD)
    output_path = tmp_path / "encrypted_signed.pdf"

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        field_name="Sig1",
        password=USER_PASSWORD,
        embed_ltv=False,
    )

    assert result.success is True, result.error
    assert input_path.read_bytes() == original
    assert output_path.read_bytes().startswith(original)
    assert _auth_flags(output_path, USER_PASSWORD) == input_flags
    owner_status, _owner_flags = _auth_flags(output_path, OWNER_PASSWORD)
    assert owner_status is AuthStatus.OWNER
    after = _field_state(output_path, "Sig1", password=USER_PASSWORD)
    assert after["is_signed"] is True
    assert after["rect"] == before["rect"]
    assert after["ap_data"] == before["ap_data"]
    assert [item.name for item in list_signature_fields(output_path, USER_PASSWORD)] == ["Sig1"]
    statuses = _validate_signatures(output_path, p12_signer, USER_PASSWORD)
    assert len(statuses) == 1
    assert statuses[0].intact is True
    assert statuses[0].valid is True
    _assert_no_temp_files(tmp_path)

    wrong_output = tmp_path / "wrong.pdf"
    wrong = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=wrong_output,
        field_name="Sig1",
        password=WRONG_PASSWORD,
        embed_ltv=False,
    )
    assert wrong.success is False
    assert wrong.output_path is None
    assert "password" in (wrong.error or "").lower()
    assert not wrong_output.exists()
    assert input_path.read_bytes() == original


def test_existing_field_encrypted_requires_form_filling_permission(
    tmp_path: Path, p12_signer
) -> None:
    restricted = StandardPermissions.ALLOW_PRINTING
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Sig1")
    input_path = builder.write_encrypted(
        tmp_path / "restricted.pdf",
        permissions=restricted,
    )
    original = input_path.read_bytes()

    user_output = tmp_path / "user_out.pdf"
    user_result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=user_output,
        field_name="Sig1",
        password=USER_PASSWORD,
        embed_ltv=False,
    )
    assert user_result.success is False
    assert user_result.output_path is None
    assert "permission" in (user_result.error or "").lower()
    assert not user_output.exists()
    assert input_path.read_bytes() == original

    owner_output = tmp_path / "owner_out.pdf"
    owner_result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=owner_output,
        field_name="Sig1",
        password=OWNER_PASSWORD,
        embed_ltv=False,
    )
    assert owner_result.success is True, owner_result.error
    assert input_path.read_bytes() == original
    assert owner_output.read_bytes().startswith(original)
    user_status, user_flags = _auth_flags(owner_output, USER_PASSWORD)
    assert user_status is AuthStatus.USER
    assert user_flags == restricted
    owner_status, _flags = _auth_flags(owner_output, OWNER_PASSWORD)
    assert owner_status is AuthStatus.OWNER
    assert _validate_signatures(owner_output, p12_signer, USER_PASSWORD)[0].valid is True
    _assert_no_temp_files(tmp_path)


def test_encrypted_existing_field_listing_requires_password(tmp_path: Path) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Sig1")
    input_path = builder.write_encrypted(tmp_path / "encrypted_list.pdf")

    assert [item.name for item in list_signature_fields(input_path, USER_PASSWORD)] == ["Sig1"]
    from pdfsigner.core.pdf_security import PDFPasswordRequiredError

    with pytest.raises(PDFPasswordRequiredError):
        list_signature_fields(input_path)


@pytest.mark.parametrize("rotation", [0, 90])
def test_existing_field_replace_appearance_with_text_style(
    tmp_path: Path, p12_signer, rotation: int
) -> None:
    builder = FormPdfBuilder()
    builder.add_page(rotation=rotation)
    builder.add_field("Sig1", rect=(100, 150, 300, 220))
    input_path = builder.write(tmp_path / f"text_{rotation}.pdf")
    output_path = tmp_path / f"text_{rotation}_out.pdf"

    with fitz.open(str(input_path)) as document:
        expected = pdf_box_to_display_rect(document[0], (100, 150, 300, 220))

    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        field_name="Sig1",
        appearance=SignatureAppearance(
            replace_field_appearance=True,
            show_name=True,
            show_date=True,
        ),
        embed_ltv=False,
    )

    assert result.success is True, result.error
    state = _field_state(output_path, "Sig1")
    assert state["has_ap"] is True
    assert state["ap_data"]
    image = _render_image(output_path)
    bbox = _non_white_bbox(image, threshold=240)
    assert bbox == pytest.approx(expected, abs=4.0)


def test_new_field_name_collision_with_signed_field_retries(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field("Signature1")
    input_path = builder.write(tmp_path / "signed_collision_input.pdf")
    signed_input = tmp_path / "signed_input.pdf"
    first = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=signed_input,
        field_name="Signature1",
        embed_ltv=False,
    )
    assert first.success is True, first.error

    output_path = tmp_path / "signed_collision_out.pdf"
    colliding_spec = SigFieldSpec(
        sig_field_name="Signature1",
        on_page=0,
        box=(200, 200, 300, 250),
    )
    execute_signing(
        signed_input,
        output_path,
        signed_input,
        SignatureFieldResult(field_spec=colliding_spec, visual_stamps=[]),
        p12_signer,
        None,
        SignatureAppearance(visible=False),
        "Test Signer",
        "Test Org",
        1,
        None,
    )

    assert output_path.exists()
    listed = {item.name: item for item in list_signature_fields(output_path)}
    assert set(listed) == {"Signature1", "Signature2"}
    assert listed["Signature1"].is_signed is True
    assert listed["Signature2"].is_signed is True
    with output_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        names = [sig.field_name for sig in reader.embedded_regular_signatures]
    assert names == ["Signature1", "Signature2"]
    statuses = _validate_signatures(output_path, p12_signer)
    assert len(statuses) == 2
    assert all(status.intact and status.valid for status in statuses)


def test_seed_mandatory_hyphenated_sha512_digest_is_respected(tmp_path: Path, p12_signer) -> None:
    builder = FormPdfBuilder()
    builder.add_page()
    builder.add_field(
        "HyphenDigest",
        seed=DictionaryObject(
            {
                pdf_name("/Type"): pdf_name("/SV"),
                pdf_name("/Ff"): NumberObject(SigSeedValFlags.DIGEST_METHOD.value),
                pdf_name("/DigestMethod"): ArrayObject([pdf_string("SHA-512")]),
            }
        ),
    )
    input_path = builder.write(tmp_path / "hyphen_digest.pdf")
    listed = list_signature_fields(input_path)
    assert listed[0].seed_digests == ("sha-512",)
    assert listed[0].rejection_reason is None

    output_path = tmp_path / "hyphen_digest_out.pdf"
    result = PDFSigner(signer=p12_signer).sign_pdf(
        input_path,
        output_path=output_path,
        field_name="HyphenDigest",
        embed_ltv=False,
    )

    assert result.success is True, result.error
    with output_path.open("rb") as stream:
        reader = PdfFileReader(stream, strict=False)
        signatures = list(reader.embedded_regular_signatures)
        assert len(signatures) == 1
        assert signatures[0].md_algorithm == "sha512"
    assert _validate_signatures(output_path, p12_signer)[0].valid is True
