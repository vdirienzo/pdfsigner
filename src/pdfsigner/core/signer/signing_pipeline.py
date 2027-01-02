"""
signing_pipeline.py - Signing pipeline execution steps

Author: Homero Thompson del Lago del Terror

Contains the execution steps for the PDF signing pipeline:
- Incremental multi-page visual stamps on the signing writer
- Signature execution with pyHanko
- Certificate chain extraction for LTV
- DSS/LTV embedding
- Audit logging for signing events
"""

import asyncio
from dataclasses import replace
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

from loguru import logger
from pyhanko.pdf_utils import generic, misc
from pyhanko.pdf_utils.generic import IndirectObject, pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.layout import BoxConstraints
from pyhanko.pdf_utils.misc import FormFillingError, PdfWriteError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.sign import signers
from pyhanko.sign.fields import (
    SigSeedSubFilter,
    SigSeedValFlags,
    append_signature_field,
)
from pyhanko.sign.general import SigningError as PyHankoSigningError
from pyhanko.sign.signers.cms_embedder import SigObjSetup
from pyhanko.sign.signers.pdf_cms import PdfCMSSignedAttributes

from pdfsigner.config.settings import get_settings
from pdfsigner.core.audit import log_signing_event
from pdfsigner.core.pdf_security import (
    PDFPasswordRequiredError,
    PDFProtectedError,
    authenticate_reader,
    check_signing_permissions,
)
from pdfsigner.core.signer.dss_manager import DSSManager
from pdfsigner.core.signer.signature_fields import (
    SignatureFieldInfo,
    find_signature_field_references,
    get_page_rotation,
    get_signature_field_page_rotation,
    inspect_signature_field,
    load_signature_field_seed_spec,
    next_free_signature_field_name,
)
from pdfsigner.core.signer.stamp_builder import (
    build_image_stamp_style,
    build_stamp_style,
    render_stamp_image,
)
from pdfsigner.core.stamp.qr_payload import build_prefix_payload_from_file
from pdfsigner.exceptions import PDFCorruptedError, SigningError
from pdfsigner.i18n import _

if TYPE_CHECKING:
    from pdfsigner.core.signer.pdf_signer import SignatureAppearance


def preprocess_pdf_with_stamps(
    input_path: Path,
    visual_stamps: list,
    template_override: str | None,
    signer_name: str | None,
    appearance: "SignatureAppearance",
    organization: str | None,
    password: str | None = None,
) -> tuple[Path, Path | None]:
    """Deprecated compatibility stub for the removed pre-rewrite step.

    Visual stamps are now applied incrementally inside :func:`execute_signing`
    on the same writer as the signature, preserving encryption and prior
    signed revisions without producing a temporary rewritten PDF.
    """
    raise SigningError(
        "Multi-page visual stamps are now applied incrementally on the "
        "authenticated writer (including encrypted PDFs); PyMuPDF rewrite "
        "preprocessing was removed"
    )


def _signer_certificate_der(signer: Any) -> bytes | None:
    """Return DER bytes for the signer certificate when available."""
    cert = getattr(signer, "signing_cert", None)
    if cert is None:
        return None
    try:
        der = _certificate_der(cert)
    except Exception as exc:
        logger.debug(f"Could not extract signer certificate for QR payload: {exc}")
        return None
    if isinstance(der, (bytes, bytearray)) and der:
        return bytes(der)
    return None


def _qr_requested_for_signing(
    appearance: "SignatureAppearance",
    template_override: str | None,
) -> bool:
    if not getattr(appearance, "visible", False):
        return False
    if getattr(appearance, "qr_enabled", False):
        return True
    template_name = (
        template_override if template_override is not None else getattr(appearance, "template", "")
    )
    if not isinstance(template_name, str) or not template_name:
        return False
    try:
        from pdfsigner.core.signature import load_template

        template = load_template(template_name)
    except Exception:
        return False
    return template is not None and any(
        getattr(layer, "type", None) == "qr" for layer in (getattr(template, "layers", []) or [])
    )


def _append_qr_warning(warnings: list[str] | None, message: str) -> None:
    if warnings is not None and message not in warnings:
        warnings.append(message)


def _build_qr_payload(
    pdf_path: Path,
    field_name: str | None,
    signer: Any,
    *,
    warnings: list[str] | None = None,
    warn_if_missing: bool = False,
) -> str | None:
    """Build the single prefix QR payload for a signing operation."""
    if not field_name:
        return None
    cert_der = _signer_certificate_der(signer)
    if cert_der is None:
        logger.warning("Signer certificate unavailable; QR payload not generated")
        if warn_if_missing:
            _append_qr_warning(
                warnings,
                _("QR code omitted: signer certificate could not be extracted"),
            )
        return None
    try:
        return build_prefix_payload_from_file(field_name, cert_der, pdf_path)
    except Exception as exc:
        logger.warning(f"Could not generate QR payload: {exc}")
        if warn_if_missing:
            _append_qr_warning(warnings, _("QR code omitted: {}").format(exc))
        return None


def _get_target_page_rotation(
    pdf_path: Path,
    field_spec,
    password: str | None = None,
) -> int:
    """Return the /Rotate value of the page targeted by a signature field."""
    if field_spec is None:
        return 0
    on_page = getattr(field_spec, "on_page", None)
    if not isinstance(on_page, int) or isinstance(on_page, bool):
        return 0
    try:
        with Path(pdf_path).open("rb") as stream:
            reader = PdfFileReader(stream, strict=False)
            authenticate_reader(reader, password)
            return get_page_rotation(reader, on_page)
    except (PDFPasswordRequiredError, PDFProtectedError):
        raise
    except Exception as exc:
        logger.debug(f"Could not determine target page rotation: {exc}")
    return 0


def _ensure_indirect_encrypt(writer) -> None:
    """Ensure the incremental writer stores /Encrypt as an indirect object.

    Some producers (notably PyMuPDF) write the encryption dictionary directly
    in the trailer. pyHanko expects an indirect reference when writing the
    updated trailer, so register the direct dictionary with the writer.
    """
    encrypt_obj = getattr(writer, "_encrypt", None)
    if encrypt_obj is None or isinstance(encrypt_obj, IndirectObject):
        return
    writer._encrypt = writer.add_object(encrypt_obj)


_SEED_SUBFILTER_MAP = {
    "/adbe.pkcs7.detached": SigSeedSubFilter.ADOBE_PKCS7_DETACHED,
    "/ETSI.CAdES.detached": SigSeedSubFilter.PADES,
}
_SUPPORTED_SEED_DIGESTS = {"sha256", "sha384", "sha512"}


def _normalize_seed_digest_name(name) -> str:
    """Normalize PDF seed digest spellings (SHA-512, sha_512, SHA512)."""
    return str(name).lower().replace("-", "").replace("_", "")


def _normalize_seed_spec_digests(sv_spec):
    """Return a seed spec with canonical digest identifiers for pyHanko checks.

    pyHanko compares the selected ``sha512`` against the raw lower-cased seed
    values, so mandatory constraints written as ``SHA-512`` would otherwise
    be rejected even though they denote the same algorithm.
    """
    if sv_spec is None or sv_spec.digest_methods is None:
        return sv_spec
    normalized = [_normalize_seed_digest_name(item) for item in sv_spec.digest_methods]
    if normalized == sv_spec.digest_methods:
        return sv_spec
    return replace(sv_spec, digest_methods=normalized)


class SigningExecutionResult(str):
    """Resolved signed field name with stamp count, QR payload and warnings."""

    field_name: str
    visual_stamp_count: int
    qr_payload: str | None
    warnings: list[str]

    def __new__(
        cls,
        field_name: str,
        visual_stamp_count: int = 0,
        *,
        qr_payload: str | None = None,
        warnings: list[str] | None = None,
    ):
        instance = super().__new__(cls, field_name)
        instance.field_name = field_name
        instance.visual_stamp_count = int(visual_stamp_count)
        instance.qr_payload = qr_payload
        instance.warnings = list(warnings or [])
        return instance


class _ExistingFieldPdfSigner(signers.PdfSigner):
    """PdfSigner that canonicalizes seed digest names before enforcement.

    Uses pinned pyHanko 0.32 ``PdfSigningSession.sv_spec`` internals only for
    existing-field signing so hyphenated seed digest names remain compatible.
    """

    def init_signing_session(self, pdf_out, existing_fields_only=False):
        session = super().init_signing_session(
            pdf_out,
            existing_fields_only=existing_fields_only,
        )
        if not hasattr(session, "sv_spec"):
            raise SigningError(
                "Existing-field signing requires pyHanko 0.32 signing-session "
                "support for normalized seed values"
            )
        session.sv_spec = _normalize_seed_spec_digests(session.sv_spec)
        return session


def _resolve_seed_signing_values(
    field_info: SignatureFieldInfo,
    sv_spec,
    timestamper,
    field_name: str,
) -> tuple[SigSeedSubFilter, str]:
    """Resolve allowed /SV seed constraints before fixing PAdES/SHA-256."""
    subfilter = SigSeedSubFilter.PADES
    md_algorithm = "sha256"
    if sv_spec is None:
        return subfilter, md_algorithm

    if sv_spec.subfilters is not None:
        supported: list[tuple[str, SigSeedSubFilter]] = []
        for candidate in sv_spec.subfilters:
            name = str(candidate.value)
            if name in _SEED_SUBFILTER_MAP:
                supported.append((name, _SEED_SUBFILTER_MAP[name]))
        if not supported:
            raise SigningError(
                f"Signature field '{field_name}' seed value dictionary does not "
                "allow a supported signature subfilter"
            )
        if sv_spec.flags & SigSeedValFlags.SUBFILTER:
            mandated = str(sv_spec.subfilters[0].value)
            if mandated not in _SEED_SUBFILTER_MAP:
                raise SigningError(
                    f"Signature field '{field_name}' seed value dictionary requires "
                    f"unsupported subfilter '{mandated}'"
                )
            subfilter = _SEED_SUBFILTER_MAP[mandated]
        else:
            subfilter = supported[0][1]

    if sv_spec.digest_methods is not None:
        supported_digests: list[str] = []
        for raw_digest in sv_spec.digest_methods:
            normalized = _normalize_seed_digest_name(raw_digest)
            if normalized in _SUPPORTED_SEED_DIGESTS:
                supported_digests.append(normalized)
        if not supported_digests:
            raise SigningError(
                f"Signature field '{field_name}' seed value dictionary does not "
                "allow a supported digest algorithm"
            )
        md_algorithm = supported_digests[0]
        if sv_spec.flags & SigSeedValFlags.DIGEST_METHOD:
            raw_allowed = [str(item) for item in sv_spec.digest_methods]
            allowed = [item.lower().replace("-", "").replace("_", "") for item in raw_allowed]
            if md_algorithm not in allowed:
                raise SigningError(
                    f"Signature field '{field_name}' seed value dictionary requires "
                    f"an incompatible digest algorithm ({', '.join(raw_allowed)})"
                )

    if sv_spec.timestamp_required and timestamper is None:
        raise SigningError(
            f"Signature field '{field_name}' requires a timestamp, but no "
            "timestamp server is configured"
        )

    return subfilter, md_algorithm


class _NoAppearanceCMSWriter:
    """Wrap a PdfCMSEmbedder coroutine and drop the appearance setup.

    pyHanko 0.32.0 does not expose an appearance switch in
    ``PdfSignatureMetadata``. To preserve an existing widget ``/AP`` without
    overwriting it, we drive the pinned pyHanko signing-session API and wrap
    its private ``cms_writer`` coroutine so the ``SigObjSetup.appearance_setup``
    field is cleared before it reaches ``PdfCMSEmbedder``.
    """

    def __init__(self, inner):
        self._inner = inner

    def __iter__(self):
        return self

    def __next__(self):
        return next(self._inner)

    def send(self, value):
        if isinstance(value, SigObjSetup):
            value = replace(value, appearance_setup=None)
        return self._inner.send(value)

    def throw(self, *args):
        return self._inner.throw(*args)

    def close(self):
        return self._inner.close()

    def __getattr__(self, name):
        return getattr(self._inner, name)


# Guarded use of pinned pyHanko 0.32 internal signing-session API. If pyHanko
# changes these attributes, surface an actionable error instead of silently
# overwriting the existing appearance.
_PYHANKO_SESSION_ATTRS = (
    "prepare_tbs_document",
    "cms_writer",
    "perform_presign_validation",
    "estimate_signature_container_size",
)


async def _async_sign_without_appearance(
    pdf_signer: signers.PdfSigner,
    writer,
    output_path: Path,
) -> None:
    session = pdf_signer.init_signing_session(writer, existing_fields_only=True)
    missing_attrs = [name for name in _PYHANKO_SESSION_ATTRS if not hasattr(session, name)]
    if missing_attrs:
        raise SigningError(
            "Preserving existing signature appearance requires pyHanko 0.32 "
            f"signing-session internals (missing: {', '.join(missing_attrs)})"
        )
    validation_info = await session.perform_presign_validation(writer)
    bytes_reserved = await session.estimate_signature_container_size(
        validation_info,
        tight=pdf_signer.signature_meta.tight_size_estimates,
    )
    original_prepare = session.prepare_tbs_document

    def prepare_without_appearance(
        validation_info,
        bytes_reserved,
        appearance_text_params=None,
    ):
        session.cms_writer = _NoAppearanceCMSWriter(session.cms_writer)
        return original_prepare(
            validation_info=validation_info,
            bytes_reserved=bytes_reserved,
            appearance_text_params=appearance_text_params,
        )

    try:
        session.prepare_tbs_document = prepare_without_appearance
    except (AttributeError, TypeError) as exc:
        raise SigningError(
            "Preserving existing signature appearance requires mutable pyHanko "
            "0.32 signing-session objects"
        ) from exc
    tbs_document = session.prepare_tbs_document(
        validation_info=validation_info,
        bytes_reserved=bytes_reserved,
    )
    with Path(output_path).open("wb") as out:
        prepared_br_digest, res_output = tbs_document.digest_tbs_document(output=out)
        post_signing_doc = await tbs_document.perform_signature(
            document_digest=prepared_br_digest.document_digest,
            pdf_cms_signed_attrs=PdfCMSSignedAttributes(
                signing_time=session.system_time,
                adobe_revinfo_attr=(
                    None if validation_info is None else validation_info.adobe_revinfo_attr
                ),
                cades_signed_attrs=pdf_signer.signature_meta.cades_signed_attr_spec,
            ),
        )
        await post_signing_doc.post_signature_processing(res_output)
        misc.finalise_output(out, res_output)


def _sign_without_appearance(
    pdf_signer: signers.PdfSigner,
    writer,
    output_path: Path,
) -> None:
    asyncio.run(_async_sign_without_appearance(pdf_signer, writer, output_path))


def _get_reader_page_count(reader: PdfFileReader) -> int | None:
    try:
        count = reader.root["/Pages"]["/Count"]
        if isinstance(count, bool):
            return None
        parsed = int(count)
    except Exception:
        return None
    return parsed if parsed > 0 else None


def _ensure_page_contents(writer, page_index: int) -> None:
    """Ensure the target page has a content stream for stamp application."""
    if not hasattr(writer, "find_page_for_modification"):
        return
    try:
        page_ref, _resources_ref = writer.find_page_for_modification(page_index)
    except (AttributeError, TypeError, ValueError):
        return
    page_obj = page_ref.get_object()
    try:
        contents_ref = page_obj.raw_get("/Contents")
    except KeyError:
        contents_ref = None
    if contents_ref is None or isinstance(contents_ref, generic.NullObject):
        page_obj[pdf_name("/Contents")] = writer.add_object(generic.StreamObject(stream_data=b""))
        writer.mark_update(page_ref)
        return
    if isinstance(contents_ref, generic.StreamObject):
        contents = generic.ArrayObject([writer.add_object(contents_ref)])
        page_obj[pdf_name("/Contents")] = writer.add_object(contents)
        writer.mark_update(page_ref)


def _apply_incremental_visual_stamps(
    writer,
    reader: PdfFileReader,
    visual_stamps: list,
    appearance: "SignatureAppearance",
    input_path: Path,
    signer_name: str | None,
    organization: str | None,
    template_override: str | None,
    *,
    excluded_pages: set[int] | None = None,
    qr_payload: str | None = None,
    warnings: list[str] | None = None,
) -> int:
    """Render visual copies once and apply them incrementally to the writer."""
    if not visual_stamps or not getattr(appearance, "visible", False):
        return 0

    image = render_stamp_image(
        appearance,
        input_path=input_path,
        signer_name=signer_name,
        organization=organization,
        template_override=template_override,
        qr_payload=qr_payload,
        warnings=warnings,
    )
    if image is None:
        logger.warning(
            "Could not render visual stamp for additional pages; continuing without visual copies"
        )
        return 0

    page_count = _get_reader_page_count(reader)
    page_rotations: dict[int, int] = {}
    styles: dict[tuple[int, float, float], Any] = {}
    applied_pages: set[int] = set()
    excluded = excluded_pages or set()
    text_params = {
        "signer": signer_name or "Digital Signature",
        "ts": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S %Z"),
    }
    applied = 0

    for pos in visual_stamps:
        page_index = getattr(pos, "page", None)
        if not isinstance(page_index, int) or isinstance(page_index, bool):
            continue
        if page_index < 0 or page_index in applied_pages or page_index in excluded:
            continue
        if page_count is not None and page_index >= page_count:
            continue
        try:
            x = float(pos.x)
            y = float(pos.y)
            width = float(pos.width)
            height = float(pos.height)
        except (AttributeError, TypeError, ValueError):
            continue
        if width <= 0 or height <= 0:
            continue

        rotation = page_rotations.get(page_index)
        if rotation is None:
            rotation = get_page_rotation(reader, page_index)
            page_rotations[page_index] = rotation
        style_key = (rotation, width, height)
        style = styles.get(style_key)
        if style is None:
            style = build_image_stamp_style(image, page_rotation=rotation)
            styles[style_key] = style

        _ensure_page_contents(writer, page_index)
        stamp_obj = style.create_stamp(
            writer,
            BoxConstraints(width=width, height=height),
            text_params,
        )
        stamp_obj.apply(page_index, x, y)
        applied_pages.add(page_index)
        applied += 1
        logger.debug(
            f"Applied incremental visual stamp to page {page_index + 1} (rotation {rotation})"
        )

    if applied:
        logger.debug(f"Applied visual stamps to {applied} additional page(s)")
    return applied


def execute_signing(
    pdf_to_sign: Path,
    output_path: Path,
    input_path: Path,
    field_result,
    signer: signers.Signer,
    timestamper,
    appearance: "SignatureAppearance",
    signer_name: str | None,
    organization: str | None,
    existing_sig_count: int,
    template_override: str | None,
    reason: str | None = None,
    location: str | None = None,
    contact_info: str | None = None,
    field_name: str | None = None,
    password: str | None = None,
) -> str:
    """
    Execute the actual PDF signing operation.

    Args:
        pdf_to_sign: PDF to sign (original or preprocessed)
        output_path: Where to save signed PDF
        input_path: Original input path (for stamp rendering)
        field_result: Signature field specification
        signer: pyHanko signer
        timestamper: TSA timestamper or None
        appearance: Signature appearance configuration
        signer_name: Certificate CN
        organization: Organization from certificate
        existing_sig_count: Number of existing signatures
        template_override: Template name override
        reason: Signature reason (e.g., "I approve this document")
        location: Signature location (e.g., "New York, NY")
        contact_info: Contact information (e.g., "email@company.com")
        field_name: Existing signature field name to fill in place
        password: User or owner password for encrypted PDFs

    Returns:
        The resolved signature field name that was signed.
    """
    existing_mode = field_name is not None

    # strict=False allows hybrid-reference PDFs (mixed xref tables/streams)
    with open(pdf_to_sign, "rb") as f:
        reader = PdfFileReader(f, strict=False)
        auth_result = authenticate_reader(reader, password)
        if auth_result is not None:
            check_signing_permissions(
                auth_result,
                create_new_field=not existing_mode,
            )
        if reader.root is None:
            raise PDFCorruptedError(pdf_to_sign.name)

        field_info: SignatureFieldInfo | None = None
        sv_spec = None
        page_rotation = 0
        if existing_mode:
            if field_name is None:  # pragma: no cover - defensive
                raise SigningError("Existing signature field name is required")
            field_info = inspect_signature_field(reader, field_name)
            if field_info is None:
                raise SigningError(f"Signature field '{field_name}' not found in PDF")
            if field_info.rejection_reason:
                raise SigningError(
                    f"Signature field '{field_name}' cannot be signed: "
                    f"{field_info.rejection_reason}"
                )
            sv_spec = load_signature_field_seed_spec(reader, field_name)
            page_rotation = get_signature_field_page_rotation(reader, field_name)
        else:
            try:
                next_field_name = next_free_signature_field_name(reader)
            except Exception:
                next_field_name = f"Signature{existing_sig_count + 1}"

        f.seek(0)
        writer = IncrementalPdfFileWriter(f, strict=False)

        if getattr(writer.prev, "encrypted", False) is True:
            writer.encrypt(password or "")
            _ensure_indirect_encrypt(writer)
            if not writer.prev.security_handler.is_authenticated():
                raise PDFPasswordRequiredError(pdf_to_sign.name)

        if existing_mode:
            if field_name is None or field_info is None:  # pragma: no cover
                raise SigningError("Existing signature field is not available")
            subfilter, md_algorithm = _resolve_seed_signing_values(
                field_info,
                sv_spec,
                timestamper,
                field_name,
            )
            sig_metadata = signers.PdfSignatureMetadata(
                field_name=field_name,
                md_algorithm=md_algorithm,
                subfilter=subfilter,
                reason=reason or None,
                location=location or None,
                contact_info=contact_info or None,
            )
            rect = field_info.rect
            widget_visible = (
                rect is not None and abs(rect[2] - rect[0]) > 0 and abs(rect[3] - rect[1]) > 0
            )
            replace_appearance = bool(getattr(appearance, "replace_field_appearance", False))
            if replace_appearance and widget_visible and rect is not None:
                import copy

                style_appearance = copy.copy(appearance)
                style_appearance.visible = True
                width_pt = abs(rect[2] - rect[0])
                height_pt = abs(rect[3] - rect[1])
                style_appearance.width_mm = width_pt * 25.4 / 72.0
                style_appearance.height_mm = height_pt * 25.4 / 72.0
                existing_stamp_warnings: list[str] = []
                qr_payload = _build_qr_payload(
                    pdf_to_sign,
                    field_name,
                    signer,
                    warnings=existing_stamp_warnings,
                    warn_if_missing=_qr_requested_for_signing(appearance, template_override),
                )
                stamp_style = build_stamp_style(
                    style_appearance,
                    input_path=input_path,
                    signer_name=signer_name,
                    organization=organization,
                    template_override=template_override,
                    page_rotation=page_rotation,
                    stretch_to_rect=True,
                    qr_payload=qr_payload,
                    warnings=existing_stamp_warnings,
                )
                pdf_signer = _ExistingFieldPdfSigner(
                    sig_metadata,
                    signer=signer,
                    stamp_style=stamp_style,
                    timestamper=timestamper,
                )
                for update_ref in find_signature_field_references(writer, field_name):
                    try:
                        writer.mark_update(update_ref)
                    except Exception as exc:
                        logger.warning(
                            "Could not mark signature widget for update; "
                            f"replaced appearance may not persist: {exc}"
                        )
                with open(output_path, "wb") as out:
                    pdf_signer.sign_pdf(
                        writer,
                        existing_fields_only=True,
                        output=out,
                    )
                return SigningExecutionResult(
                    field_name,
                    0,
                    qr_payload=qr_payload,
                    warnings=existing_stamp_warnings,
                )

            # Preserve an existing /AP (or leave an invisible field without
            # one): embed the CMS without touching the widget appearance.
            pdf_signer = _ExistingFieldPdfSigner(
                sig_metadata,
                signer=signer,
                timestamper=timestamper,
            )
            _sign_without_appearance(pdf_signer, writer, output_path)
            return field_name

        # New signature field mode.
        field_spec = getattr(field_result, "field_spec", None)
        if field_spec is not None:
            for attempt in range(2):
                try:
                    append_signature_field(writer, field_spec)
                    break
                except (PdfWriteError, PyHankoSigningError, FormFillingError) as exc:
                    message = str(exc).lower()
                    collision = "already exists" in message or "exists but" in message
                    filled_collision = "appears to be filled already" in message
                    if attempt == 0 and (collision or filled_collision):
                        retry_name = next_free_signature_field_name(reader)
                        if retry_name == field_spec.sig_field_name:
                            raise
                        field_spec = replace(field_spec, sig_field_name=retry_name)
                        continue
                    raise
            sig_field_name = field_spec.sig_field_name
            page_rotation = _get_target_page_rotation(
                pdf_to_sign,
                field_spec,
                password=password,
            )
        else:
            sig_field_name = next_field_name

        stamp_warnings: list[str] = []
        qr_payload = (
            _build_qr_payload(
                pdf_to_sign,
                sig_field_name,
                signer,
                warnings=stamp_warnings,
                warn_if_missing=_qr_requested_for_signing(appearance, template_override),
            )
            if getattr(appearance, "visible", False)
            else None
        )

        raw_visual_stamps = getattr(field_result, "visual_stamps", None)
        visual_stamps = (
            list(raw_visual_stamps) if isinstance(raw_visual_stamps, (list, tuple)) else []
        )
        applied_visual_stamps = 0
        if visual_stamps and getattr(appearance, "visible", False):
            excluded_pages: set[int] = set()
            field_page = getattr(field_spec, "on_page", None)
            if isinstance(field_page, int) and not isinstance(field_page, bool):
                excluded_pages.add(field_page)
            applied_visual_stamps = _apply_incremental_visual_stamps(
                writer,
                reader,
                visual_stamps,
                appearance,
                input_path,
                signer_name,
                organization,
                template_override,
                excluded_pages=excluded_pages,
                qr_payload=qr_payload,
                warnings=stamp_warnings,
            )

        stamp_style = build_stamp_style(
            appearance,
            input_path=input_path,
            signer_name=signer_name,
            organization=organization,
            template_override=template_override,
            page_rotation=page_rotation,
            qr_payload=qr_payload,
            warnings=stamp_warnings,
        )

        sig_metadata = signers.PdfSignatureMetadata(
            field_name=sig_field_name,
            md_algorithm="sha256",
            subfilter=SigSeedSubFilter.PADES,
            reason=reason or None,
            location=location or None,
            contact_info=contact_info or None,
        )

        pdf_signer = signers.PdfSigner(
            sig_metadata,
            signer=signer,
            stamp_style=stamp_style,
            timestamper=timestamper,
        )

        with open(output_path, "wb") as out:
            pdf_signer.sign_pdf(writer, output=out)
        return SigningExecutionResult(
            sig_field_name,
            applied_visual_stamps,
            qr_payload=qr_payload,
            warnings=stamp_warnings,
        )


def _certificate_der(cert_ref) -> bytes:
    """Return DER bytes from an asn1crypto or cryptography certificate."""
    if hasattr(cert_ref, "dump"):
        return cert_ref.dump()
    from cryptography.hazmat.primitives.serialization import Encoding

    if hasattr(cert_ref, "public_bytes"):
        return cert_ref.public_bytes(Encoding.DER)
    raise TypeError(f"Unsupported certificate object: {type(cert_ref).__name__}")


def _order_cert_chain(certs: list) -> list:
    """Deduplicate certificates by DER and order them leaf -> issuer -> root."""
    seen: set[bytes] = set()
    unique = []
    for cert in certs:
        der = _certificate_der(cert)
        if der in seen:
            continue
        seen.add(der)
        unique.append(cert)

    if len(unique) < 2:
        return unique

    # Prefer the certificate that is not the issuer of any other cert as leaf
    # when no signing certificate was supplied.
    issuer_names = {cert.issuer for cert in unique}
    leaf = next(
        (cert for cert in unique if cert.subject not in issuer_names),
        unique[0],
    )
    ordered = [leaf]
    remaining = [cert for cert in unique if cert is not leaf]
    while remaining:
        current = ordered[-1]
        try:
            if current.subject == current.issuer:
                break
            match_index = next(
                (
                    index
                    for index, candidate in enumerate(remaining)
                    if candidate.subject == current.issuer
                ),
                None,
            )
        except Exception:
            break
        if match_index is None:
            break
        ordered.append(remaining.pop(match_index))
    ordered.extend(remaining)
    return ordered


def is_certificate_chain_complete(cert_chain: list) -> bool:
    """Return True when the chain is linked from leaf to a self-signed root.

    A leaf-only bundle has no issuer/root certificate available and is treated
    as incomplete for LTV purposes even when the leaf is self-signed.
    Non-X.509 placeholders cannot be inspected and are treated as incomplete.
    """
    from cryptography import x509

    if not cert_chain:
        return False
    if not all(isinstance(cert, x509.Certificate) for cert in cert_chain):
        return False
    if len(cert_chain) < 2:
        return False
    try:
        for cert, issuer in zip(cert_chain, cert_chain[1:]):
            if cert.issuer != issuer.subject:
                return False
        last = cert_chain[-1]
        return last.subject == last.issuer
    except Exception:
        return False


def extract_cert_chain(signer: signers.Signer) -> list:
    """
    Extract certificate chain from signer in cryptography format.

    Converts the signing certificate and any intermediate certificates
    from asn1crypto (pyHanko format) to cryptography format for use
    with DSSManager, deduplicating by DER and ordering the chain from
    the signing certificate up to the root CA.

    Args:
        signer: pyHanko signer with certificate info

    Returns:
        List of cryptography certificates from signing cert to root
    """
    from cryptography import x509
    from cryptography.hazmat.backends import default_backend

    certs = []

    # Add signing certificate first so ordering starts from the leaf.
    if signer.signing_cert:
        try:
            cert_der = _certificate_der(signer.signing_cert)
            cert = x509.load_der_x509_certificate(cert_der, default_backend())
            certs.append(cert)
            logger.debug("Extracted signing certificate for LTV")
        except Exception as e:
            logger.warning(f"Could not extract signing certificate: {e}")

    # Add chain/intermediate certificates from cert_registry.
    if hasattr(signer, "cert_registry") and signer.cert_registry:
        try:
            for cert_ref in signer.cert_registry:
                try:
                    cert_der = _certificate_der(cert_ref)
                    cert = x509.load_der_x509_certificate(cert_der, default_backend())
                    certs.append(cert)
                except Exception as e:
                    logger.warning(f"Could not load certificate from registry: {e}")
        except Exception as e:
            logger.warning(f"Could not iterate cert_registry: {e}")

    cert_chain = _order_cert_chain(certs)
    logger.info(f"Extracted {len(cert_chain)} certificate(s) for LTV")
    return cert_chain


def embed_ltv_info(
    pdf_path: Path,
    cert_chain: list,
    dss_manager: DSSManager | None = None,
) -> DSSManager:
    """
    Embed DSS with OCSP/CRL for LTV validation.

    Collects validation information (OCSP responses, CRLs) for the
    certificate chain and embeds them into the signed PDF as a
    Document Security Store (DSS).

    Args:
        pdf_path: Path to the signed PDF
        cert_chain: List of certificates (cryptography format)
        dss_manager: Existing DSSManager to reuse (for batch operations)

    Returns:
        The DSSManager instance (for reuse in batch operations)

    Raises:
        Exception: If DSS embedding fails and ltv_fail_open is False
    """
    settings = get_settings()

    # Reuse DSSManager across batch operations (no per-file state)
    if dss_manager is None:
        dss_manager = DSSManager(
            ocsp_timeout=settings.ltv_ocsp_timeout,
            crl_timeout=settings.ltv_crl_timeout,
            prefer_ocsp=settings.ltv_prefer_ocsp,
        )

    logger.info("Collecting validation info for LTV")
    validation_info = dss_manager.collect_validation_info(cert_chain)

    if not validation_info.is_empty():
        logger.info("Embedding DSS into signed PDF")
        dss_manager.embed_dss(pdf_path, validation_info)
        logger.debug(
            f"DSS embedded: {len(validation_info.ocsp_responses)} OCSP, "
            f"{len(validation_info.crls)} CRLs, "
            f"{len(validation_info.certificates)} certs"
        )
    else:
        logger.warning("No validation info collected for LTV")

    return dss_manager


def log_signing_success(
    signer: signers.Signer,
    signer_name: str | None,
    input_path: Path,
    output_path: Path,
    template_override: str | None,
    reason: str | None,
    location: str | None,
) -> None:
    """Log audit event for successful signing."""
    certificate_serial = None
    certificate_issuer = None
    try:
        if signer.signing_cert:
            certificate_serial = hex(signer.signing_cert.serial_number)
            certificate_issuer = signer.signing_cert.issuer.human_friendly
    except (TypeError, AttributeError):
        pass

    log_signing_event(
        document_path=str(input_path),
        certificate_serial=certificate_serial,
        certificate_issuer=certificate_issuer,
        user_cn=signer_name,
        success=True,
        details={
            "template": template_override or "none",
            "output": str(output_path),
            "reason": reason,
            "location": location,
        },
    )


def log_signing_failure(
    input_path: Path,
    error: Exception,
    signer: signers.Signer | None = None,
    signer_name: str | None = None,
) -> None:
    """Log audit event for failed signing."""
    certificate_serial = None
    certificate_issuer = None
    user_cn = None
    try:
        if signer is not None and signer.signing_cert:
            certificate_serial = hex(signer.signing_cert.serial_number)
            certificate_issuer = signer.signing_cert.issuer.human_friendly
            user_cn = signer_name
    except (TypeError, AttributeError):
        pass

    log_signing_event(
        document_path=str(input_path),
        certificate_serial=certificate_serial,
        certificate_issuer=certificate_issuer,
        user_cn=user_cn,
        success=False,
        error=str(error),
        details={"error_type": type(error).__name__, "error_message": str(error)},
    )
