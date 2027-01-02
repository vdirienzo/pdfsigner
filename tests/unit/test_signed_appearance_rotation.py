"""Regression tests for signed signature appearance on rotated PDF pages."""

from __future__ import annotations

import shutil
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import fitz
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from PIL import Image, ImageDraw
from pyhanko.sign import signers
from pyhanko.sign.fields import SigFieldSpec

from pdfsigner.core.mock.mock_batch import MockBatchManager
from pdfsigner.core.pdf_analyzer.page_geometry import (
    CustomPosition,
    resolve_custom_display_rect,
)
from pdfsigner.core.pdf_analyzer.position_finder import PositionPreference
from pdfsigner.core.signature import load_template
from pdfsigner.core.signer.pdf_signer import SignatureAppearance
from pdfsigner.core.signer.signature_field import create_signature_field_with_stamps
from pdfsigner.core.signer.signing_pipeline import execute_signing
from pdfsigner.core.signer.stamp_builder import build_stamp_style

MM_TO_PT = 72.0 / 25.4
STAMP_WIDTH_PT = 100.0
STAMP_HEIGHT_PT = 50.0


@pytest.fixture(scope="module")
def simple_signer(tmp_path_factory) -> signers.SimpleSigner:
    """Create a real pyHanko SimpleSigner with a temporary self-signed cert."""
    cert_dir = tmp_path_factory.mktemp("signed_appearance_certs")
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.COMMON_NAME, "Test Signer"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Test Org"),
        ]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(datetime.now(UTC))
        .not_valid_after(datetime.now(UTC) + timedelta(days=1))
        .sign(private_key, hashes.SHA256())
    )
    key_file = cert_dir / "test_key.pem"
    cert_file = cert_dir / "test_cert.pem"
    key_file.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_file.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    return signers.SimpleSigner.load(
        key_file=str(key_file),
        cert_file=str(cert_file),
        ca_chain_files=None,
        key_passphrase=None,
    )


def _quadrant_image(width: int = 200, height: int = 100) -> Image.Image:
    """Return a 2:1 image with four colored quadrants to check orientation."""
    image = Image.new("RGB", (width, height), (255, 255, 255))
    draw = ImageDraw.Draw(image)
    half_w = width // 2
    half_h = height // 2
    draw.rectangle((0, 0, half_w - 1, half_h - 1), fill=(255, 0, 0))
    draw.rectangle((half_w, 0, width - 1, half_h - 1), fill=(0, 255, 0))
    draw.rectangle((0, half_h, half_w - 1, height - 1), fill=(0, 0, 255))
    draw.rectangle((half_w, half_h, width - 1, height - 1), fill=(255, 255, 0))
    return image


def _create_page_pdf(path: Path, rotation: int, with_cropbox: bool = True) -> Path:
    doc = fitz.open()
    page = doc.new_page(width=400, height=600)
    if with_cropbox:
        page.set_cropbox(fitz.Rect(50, 100, 350, 500))
    if rotation:
        page.set_rotation(rotation)
    doc.save(str(path))
    doc.close()
    return path


def _render_pixmap_image(path: Path) -> tuple[fitz.Pixmap, Image.Image]:
    with fitz.open(str(path)) as doc:
        pixmap = doc[0].get_pixmap(alpha=False)
    image = Image.frombytes("RGB", (pixmap.width, pixmap.height), pixmap.samples)
    return pixmap, image


def _ink_bbox(image: Image.Image, threshold: int = 200) -> tuple[int, int, int, int]:
    """Return the bbox of strongly colored pixels."""
    pixels = image.load()
    xs: list[int] = []
    ys: list[int] = []
    for y in range(image.height):
        for x in range(image.width):
            r, g, b = pixels[x, y]
            if min(r, g, b) < threshold:
                xs.append(x)
                ys.append(y)
    assert xs and ys, "Expected rendered stamp ink"
    return (min(xs), min(ys), max(xs) + 1, max(ys) + 1)


def _non_white_bbox(image: Image.Image, threshold: int = 250) -> tuple[int, int, int, int]:
    """Return the bbox of non-white pixels."""
    pixels = image.load()
    xs: list[int] = []
    ys: list[int] = []
    for y in range(image.height):
        for x in range(image.width):
            r, g, b = pixels[x, y]
            if min(r, g, b) < threshold:
                xs.append(x)
                ys.append(y)
    assert xs and ys, "Expected rendered stamp pixels"
    return (min(xs), min(ys), max(xs) + 1, max(ys) + 1)


def _assert_color(actual: tuple[int, int, int], expected: tuple[int, int, int]) -> None:
    assert all(abs(a - e) <= 80 for a, e in zip(actual, expected, strict=True)), (
        actual,
        expected,
    )


def test_build_stamp_style_accepts_page_rotation_and_rotates_template_image() -> None:
    image = _quadrant_image()
    appearance = SignatureAppearance(visible=True)

    with patch(
        "pdfsigner.core.signer.stamp_builder.render_template_stamp_image",
        return_value=image,
    ):
        unrotated = build_stamp_style(appearance, template_override="test")
        rotated = build_stamp_style(
            appearance,
            template_override="test",
            page_rotation=90,
        )

    assert unrotated is not None
    assert unrotated.background is not None
    assert unrotated.background.image is image
    assert rotated is not None
    assert rotated.background is not None
    assert rotated.background.image.size == (100, 200)


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_signed_appearance_displays_upright_at_custom_position_on_rotated_page(
    tmp_path: Path,
    simple_signer: signers.SimpleSigner,
    rotation: int,
) -> None:
    pdf_path = _create_page_pdf(tmp_path / f"rotated_{rotation}.pdf", rotation)
    position = CustomPosition(0.35, 0.6)
    stamp_width_mm = STAMP_WIDTH_PT / MM_TO_PT
    stamp_height_mm = STAMP_HEIGHT_PT / MM_TO_PT

    with fitz.open(str(pdf_path)) as doc:
        page = doc[0]
        expected = resolve_custom_display_rect(
            position,
            page.rect.width,
            page.rect.height,
            STAMP_WIDTH_PT,
            STAMP_HEIGHT_PT,
        )

    appearance = SignatureAppearance(
        visible=True,
        page="first",
        width_mm=stamp_width_mm,
        height_mm=stamp_height_mm,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
    )
    field_result = create_signature_field_with_stamps(
        pdf_path,
        True,
        "first",
        stamp_width_mm,
        stamp_height_mm,
        PositionPreference.CUSTOM,
        custom_position=position,
    )
    output_path = tmp_path / f"signed_{rotation}.pdf"
    with patch(
        "pdfsigner.core.signer.stamp_builder.render_template_stamp_image",
        return_value=_quadrant_image(),
    ):
        execute_signing(
            pdf_path,
            output_path,
            pdf_path,
            field_result,
            simple_signer,
            None,
            appearance,
            "Test Signer",
            "Test Org",
            0,
            "rotation-test",
        )

    _pixmap, image = _render_pixmap_image(output_path)
    bbox = _ink_bbox(image)
    for actual, expected_value in zip(bbox, expected, strict=True):
        assert actual == pytest.approx(expected_value, abs=3.0)

    x0, y0, x1, y1 = expected
    mid_x = (x0 + x1) / 2.0
    mid_y = (y0 + y1) / 2.0
    top_left = image.getpixel((int((x0 + mid_x) / 2), int((y0 + mid_y) / 2)))
    top_right = image.getpixel((int((mid_x + x1) / 2), int((y0 + mid_y) / 2)))
    bottom_left = image.getpixel((int((x0 + mid_x) / 2), int((mid_y + y1) / 2)))
    bottom_right = image.getpixel((int((mid_x + x1) / 2), int((mid_y + y1) / 2)))
    _assert_color(top_left, (255, 0, 0))
    _assert_color(top_right, (0, 255, 0))
    _assert_color(bottom_left, (0, 0, 255))
    _assert_color(bottom_right, (255, 255, 0))


def test_execute_signing_passes_target_page_rotation_to_stamp_style(
    tmp_path: Path, monkeypatch
) -> None:
    from pdfsigner.core.signer import signing_pipeline

    pdf_path = tmp_path / "two_pages.pdf"
    doc = fitz.open()
    doc.new_page(width=400, height=600)
    page = doc.new_page(width=400, height=600)
    page.set_rotation(90)
    doc.save(str(pdf_path))
    doc.close()

    field_spec = SigFieldSpec(
        sig_field_name="Signature1",
        on_page=1,
        box=(10, 10, 110, 60),
    )
    field_result = SimpleNamespace(field_spec=field_spec, visual_stamps=[])
    captured: dict[str, object] = {}

    def fake_build_style(*args, **kwargs):
        captured.update(kwargs)
        return None

    monkeypatch.setattr(signing_pipeline, "build_stamp_style", fake_build_style)
    fake_signer_cls = MagicMock()
    fake_signer_cls.return_value = MagicMock()
    monkeypatch.setattr(signing_pipeline.signers, "PdfSigner", fake_signer_cls)

    execute_signing(
        pdf_path,
        tmp_path / "out.pdf",
        pdf_path,
        field_result,
        MagicMock(),
        None,
        SignatureAppearance(visible=True),
        "Test Signer",
        "Test Org",
        0,
        None,
    )

    assert captured["page_rotation"] == 90


def test_unrotated_real_signing_preview_and_dryrun_geometry_parity(
    tmp_path: Path, simple_signer: signers.SimpleSigner
) -> None:
    template = load_template("default")
    assert template is not None
    position = CustomPosition(0.35, 0.6)
    stamp_width_pt = template.width_mm * MM_TO_PT
    stamp_height_pt = template.height_mm * MM_TO_PT

    real_input = _create_page_pdf(tmp_path / "real_input.pdf", rotation=0)
    dry_input = tmp_path / "dry_input.pdf"
    shutil.copyfile(real_input, dry_input)

    with fitz.open(str(real_input)) as doc:
        page = doc[0]
        expected = resolve_custom_display_rect(
            position,
            page.rect.width,
            page.rect.height,
            stamp_width_pt,
            stamp_height_pt,
        )

    appearance = SignatureAppearance(
        visible=True,
        page="first",
        width_mm=template.width_mm,
        height_mm=template.height_mm,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
    )
    field_result = create_signature_field_with_stamps(
        real_input,
        True,
        "first",
        template.width_mm,
        template.height_mm,
        PositionPreference.CUSTOM,
        custom_position=position,
    )
    real_output = tmp_path / "real_signed.pdf"
    execute_signing(
        real_input,
        real_output,
        real_input,
        field_result,
        simple_signer,
        None,
        appearance,
        "Test Signer",
        "Test Org",
        0,
        "default",
    )

    dry_result = MockBatchManager().sign_batch(
        pdf_files=[dry_input],
        appearance=appearance,
        template_override="default",
        delay=0,
    )
    assert dry_result.all_successful
    dry_output = dry_result.results[0].output_path
    assert dry_output is not None

    _real_pixmap, real_image = _render_pixmap_image(real_output)
    _dry_pixmap, dry_image = _render_pixmap_image(dry_output)
    real_bbox = _non_white_bbox(real_image)
    dry_bbox = _non_white_bbox(dry_image)

    for bbox in (real_bbox, dry_bbox):
        for actual, expected_value in zip(bbox, expected, strict=True):
            assert actual == pytest.approx(expected_value, abs=3.0)


def test_text_only_stamp_unchanged_at_rotation_zero_and_pre_rotated_when_rotated() -> None:
    appearance = SignatureAppearance(visible=True, width_mm=50, height_mm=20)

    unrotated = build_stamp_style(appearance)
    rotated = build_stamp_style(appearance, page_rotation=90)

    assert unrotated is not None
    assert unrotated.background is None
    assert unrotated.stamp_text
    assert rotated is not None
    assert rotated.background is not None
    rotated_image = rotated.background.image
    assert rotated_image.width < rotated_image.height


def test_build_stamp_style_rotated_qr_stamp_rotates_and_cleans_temp_file(
    tmp_path: Path, monkeypatch
) -> None:
    from pdfsigner.core.stamp import stamp_composer

    pdf_path = tmp_path / "hash_source.pdf"
    pdf_path.write_bytes(b"%PDF-1.4\n%%EOF")
    temp_stamp = tmp_path / "qr_stamp.png"
    _quadrant_image().save(temp_stamp)

    monkeypatch.setattr(
        stamp_composer,
        "compose_stamp_with_qr",
        lambda **kwargs: temp_stamp,
    )
    appearance = SignatureAppearance(visible=True, qr_enabled=True)

    from pdfsigner.core.stamp.qr_payload import encode_qr_payload

    style = build_stamp_style(
        appearance,
        input_path=pdf_path,
        signer_name="Test Signer",
        template_override="",
        page_rotation=90,
        qr_payload=encode_qr_payload(
            field_name="Signature1",
            cert_der=b"test-cert",
            prefix=b"%PDF-1.4\n%%EOF",
        ),
    )

    assert style is not None
    assert style.background is not None
    assert style.background.image.size == (100, 200)
    assert not temp_stamp.exists()


def test_real_signing_text_only_stamp_on_rotated_page(
    tmp_path: Path, simple_signer: signers.SimpleSigner
) -> None:
    pdf_path = _create_page_pdf(tmp_path / "text_rotated.pdf", rotation=90)
    position = CustomPosition(0.35, 0.6)
    stamp_width_mm = STAMP_WIDTH_PT / MM_TO_PT
    stamp_height_mm = STAMP_HEIGHT_PT / MM_TO_PT

    with fitz.open(str(pdf_path)) as doc:
        page = doc[0]
        expected = resolve_custom_display_rect(
            position,
            page.rect.width,
            page.rect.height,
            STAMP_WIDTH_PT,
            STAMP_HEIGHT_PT,
        )

    appearance = SignatureAppearance(
        visible=True,
        page="first",
        width_mm=stamp_width_mm,
        height_mm=stamp_height_mm,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
    )
    field_result = create_signature_field_with_stamps(
        pdf_path,
        True,
        "first",
        stamp_width_mm,
        stamp_height_mm,
        PositionPreference.CUSTOM,
        custom_position=position,
    )
    output_path = tmp_path / "text_rotated_signed.pdf"
    execute_signing(
        pdf_path,
        output_path,
        pdf_path,
        field_result,
        simple_signer,
        None,
        appearance,
        "Test Signer",
        "Test Org",
        0,
        "",
    )

    _pixmap, image = _render_pixmap_image(output_path)
    bbox = _ink_bbox(image, threshold=200)
    for actual, expected_value in zip(bbox, expected, strict=True):
        assert actual == pytest.approx(expected_value, abs=3.0)


@pytest.mark.parametrize("rotation", [0, 90, 180, 270])
def test_signed_aspect_mismatch_stamp_anchors_bottom_left_on_rotated_page(
    tmp_path: Path,
    simple_signer: signers.SimpleSigner,
    rotation: int,
) -> None:
    from pdfsigner.core.pdf_analyzer.page_geometry import fit_stamp_in_box

    pdf_path = _create_page_pdf(tmp_path / f"aspect_{rotation}.pdf", rotation)
    position = CustomPosition(0.35, 0.6)
    stamp_width_mm = STAMP_WIDTH_PT / MM_TO_PT
    stamp_height_mm = STAMP_HEIGHT_PT / MM_TO_PT

    with fitz.open(str(pdf_path)) as doc:
        page = doc[0]
        field_rect = resolve_custom_display_rect(
            position,
            page.rect.width,
            page.rect.height,
            STAMP_WIDTH_PT,
            STAMP_HEIGHT_PT,
        )
    fx0, fy0, fx1, fy1 = field_rect
    x_off, y_off, width, height = fit_stamp_in_box(500, 100, fx1 - fx0, fy1 - fy0)
    expected = (fx0 + x_off, fy0 + y_off, fx0 + x_off + width, fy0 + y_off + height)

    strip = Image.new("RGB", (500, 100), (255, 0, 0))
    pdraw = ImageDraw.Draw(strip)
    pdraw.rectangle((0, 50, 499, 99), fill=(0, 0, 255))

    appearance = SignatureAppearance(
        visible=True,
        page="first",
        width_mm=stamp_width_mm,
        height_mm=stamp_height_mm,
        position_preference=PositionPreference.CUSTOM,
        custom_position=position,
    )
    field_result = create_signature_field_with_stamps(
        pdf_path,
        True,
        "first",
        stamp_width_mm,
        stamp_height_mm,
        PositionPreference.CUSTOM,
        custom_position=position,
    )
    output_path = tmp_path / f"aspect_signed_{rotation}.pdf"
    with patch(
        "pdfsigner.core.signer.stamp_builder.render_template_stamp_image",
        return_value=strip,
    ):
        execute_signing(
            pdf_path,
            output_path,
            pdf_path,
            field_result,
            simple_signer,
            None,
            appearance,
            "Test Signer",
            "Test Org",
            0,
            "rotation-test",
        )

    _pixmap, image = _render_pixmap_image(output_path)
    red_bbox = _ink_bbox(image)
    for actual, expected_value in zip(red_bbox, expected, strict=True):
        assert actual == pytest.approx(expected_value, abs=3.0)

    ex0, ey0, ex1, ey1 = expected
    emid_y = (ey0 + ey1) / 2.0
    _assert_color(image.getpixel((int((ex0 + ex1) / 2), int((ey0 + emid_y) / 2))), (255, 0, 0))
    _assert_color(image.getpixel((int((ex0 + ex1) / 2), int((emid_y + ey1) / 2))), (0, 0, 255))
