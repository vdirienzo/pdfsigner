"""
signing_pipeline.py - Signing pipeline execution steps

Author: Homero Thompson del Lago del Terror

Contains the execution steps for the PDF signing pipeline:
- PDF preprocessing with visual stamps
- Signature execution with pyHanko
- Certificate chain extraction for LTV
- DSS/LTV embedding
- Audit logging for signing events
"""

import asyncio
from dataclasses import replace
from pathlib import Path
from typing import TYPE_CHECKING

from loguru import logger
from pyhanko.pdf_utils import misc
from pyhanko.pdf_utils.generic import IndirectObject
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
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
    is_encrypted_pdf,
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
    add_visual_stamps_to_pdf,
    build_stamp_style,
    render_raw_stamp,
    render_template_stamp,
)
from pdfsigner.exceptions import PDFCorruptedError, SigningError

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
    """
    Add visual stamps to additional pages if needed.

    Args:
        input_path: Original PDF path
        visual_stamps: List of stamp positions for non-signature pages
        template_override: Template name override
        signer_name: Certificate CN
        appearance: Signature appearance configuration
        organization: Organization from certificate
        password: Optional PDF password (unused; encrypted PDFs are rejected
            before any PyMuPDF rewrite)

    Returns:
        Tuple of (pdf_to_sign, temp_pdf_path or None)
    """
    if not visual_stamps:
        return input_path, None

    if is_encrypted_pdf(input_path):
        raise SigningError(
            "Multi-page visual stamps are not supported for encrypted PDFs; "
            "sign a single page instead"
        )

    import os
    import tempfile

    if template_override is not None:
        template_name = template_override
    else:
        template_name = getattr(appearance, "template", "") or ""
    if isinstance(template_name, str) and template_name:
        stamp_image_path = render_template_stamp(
            template_name,
            signer_name,
            input_path,
            appearance,
            organization=organization,
        )
    else:
        stamp_image_path = render_raw_stamp(
            appearance,
            input_path=input_path,
            signer_name=signer_name,
            organization=organization,
        )

    if not stamp_image_path:
        return input_path, None

    stamp_path = Path(stamp_image_path)
    temp_pdf_path: Path | None = None
    try:
        temp_fd, temp_pdf_str = tempfile.mkstemp(suffix=".pdf")
        temp_pdf_path = Path(temp_pdf_str)
        os.close(temp_fd)

        add_visual_stamps_to_pdf(
            input_path,
            temp_pdf_path,
            visual_stamps,
            stamp_path,
        )
    except BaseException:
        if temp_pdf_path is not None:
            temp_pdf_path.unlink(missing_ok=True)
        raise
    finally:
        stamp_path.unlink(missing_ok=True)

    if temp_pdf_path is None:  # pragma: no cover - defensive
        return input_path, None
    logger.debug(f"Added visual stamps to {len(visual_stamps)} additional page(s)")
    return temp_pdf_path, temp_pdf_path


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
            if replace_appearance and widget_visible:
                import copy

                style_appearance = copy.copy(appearance)
                style_appearance.visible = True
                width_pt = abs(rect[2] - rect[0])
                height_pt = abs(rect[3] - rect[1])
                style_appearance.width_mm = width_pt * 25.4 / 72.0
                style_appearance.height_mm = height_pt * 25.4 / 72.0
                stamp_style = build_stamp_style(
                    style_appearance,
                    input_path=input_path,
                    signer_name=signer_name,
                    organization=organization,
                    template_override=template_override,
                    page_rotation=page_rotation,
                    stretch_to_rect=True,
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
                return field_name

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

        stamp_style = build_stamp_style(
            appearance,
            input_path=input_path,
            signer_name=signer_name,
            organization=organization,
            template_override=template_override,
            page_rotation=page_rotation,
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
        return sig_field_name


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
